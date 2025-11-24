#include "SessionAnalyzer.h"

#include "clang/AST/ASTContext.h"
#include "clang/AST/StmtVisitor.h"
#include "clang/Lex/Lexer.h"
#include "clang/Basic/SourceManager.h"
#include "llvm/Support/raw_ostream.h"

#include <regex>

using namespace clang;

// HSM API names
static const char *SESSION_OPEN        = "ecy_hsm_Csai_OpenSession";
static const char *SESSION_CLOSE       = "ecy_hsm_Csai_CloseSession";
static const char *SESSION_CLOSE_ASYNC = "ecy_hsm_Csai_CloseSessionAsync";
static const char *POLL_HANDLE         = "ecy_hsm_Csai_PollHandle";

// Extended set of all CycurHSM job-starting APIs we treat as "job"
static const std::set<std::string> JOB_START_APIS = {
    "ecy_hsm_Csai_HashStart",
    "ecy_hsm_Csai_HashFast",
    "ecy_hsm_Csai_Update",
    "ecy_hsm_Csai_Finish",

    "ecy_hsm_Csai_MacGenerateFast",
    "ecy_hsm_Csai_MacVerifyFast",
    "ecy_hsm_Csai_MacGenerate",
    "ecy_hsm_Csai_MacVerify",

    "ecy_hsm_Csai_BulkMacVerifyFast",
    "ecy_hsm_Csai_BulkMacGenerateFast",

    "ecy_hsm_Csai_WriteKeyToNv",
    "ecy_hsm_Csai_WriteData",
    "ecy_hsm_Csai_DeleteData",

    "ecy_hsm_Csai_LoadKey",
    "ecy_hsm_Csai_LoadKeyFast",
    "ecy_hsm_Csai_GenerateKey",

    "ecy_hsm_Csai_TbRefTblPartInit",
    "ecy_hsm_Csai_TbRefTblPartUpdate",
    "ecy_hsm_Csai_TbRefTblPartFinish",
    "ecy_hsm_Csai_TbSwInfoRead",
    "ecy_hsm_Csai_TbSwInfoWrite",

    "ecy_hsm_Csai_Encrypt",
    "ecy_hsm_Csai_Decrypt",
    "ecy_hsm_Csai_EncryptFast",
    "ecy_hsm_Csai_DecryptFast",

    "ecy_hsm_Csai_GetRandom",
    "ecy_hsm_Csai_GetRandomFast",

    "SHE_LoadKey",
    "SHE_PrepareKeyUpdate",
    "SHE_VerifyMac",
    "SHE_GenerateMac"
};

// ============================================================
// SummaryCollectorVisitor: learn wrappers like close(s) { CloseSession(s); }
// ============================================================

SummaryCollectorVisitor::SummaryCollectorVisitor(
    ASTContext &Ctx,
    std::map<std::string, FunctionSummary> &Summaries)
    : Context(Ctx), Summaries(Summaries) {}

bool SummaryCollectorVisitor::VisitFunctionDecl(FunctionDecl *FD) {
    if (!FD->hasBody())
        return true;

    std::string Name = FD->getNameAsString();
    FunctionSummary FS;
    collectFromBody(FD, FS);

    if (!FS.CloseParamIndices.empty() || !FS.PollParamIndices.empty()) {
        Summaries[Name] = FS;
    }
    return true;
}

void SummaryCollectorVisitor::collectFromBody(FunctionDecl *FD,
                                              FunctionSummary &FS) {
    Stmt *Body = FD->getBody();
    if (!Body)
        return;

    std::function<void(Stmt *)> VisitS = [&](Stmt *S) {
        if (auto *CE = dyn_cast<CallExpr>(S)) {
            std::string CName;
            if (FunctionDecl *Callee = CE->getDirectCallee())
                CName = Callee->getNameAsString();

            if ((CName == SESSION_CLOSE || CName == SESSION_CLOSE_ASYNC) &&
                CE->getNumArgs() >= 1) {

                Expr *Arg0 = CE->getArg(0)->IgnoreParenImpCasts();
                if (auto *DRE = dyn_cast<DeclRefExpr>(Arg0)) {
                    if (auto *Param = dyn_cast<ParmVarDecl>(DRE->getDecl())) {
                        unsigned idx = Param->getFunctionScopeIndex();
                        FS.CloseParamIndices.insert(idx);
                    }
                }
            } else if (CName == POLL_HANDLE && CE->getNumArgs() >= 1) {
                Expr *Arg0 = CE->getArg(0)->IgnoreParenImpCasts();
                if (auto *DRE = dyn_cast<DeclRefExpr>(Arg0)) {
                    if (auto *Param = dyn_cast<ParmVarDecl>(DRE->getDecl())) {
                        unsigned idx = Param->getFunctionScopeIndex();
                        FS.PollParamIndices.insert(idx);
                    }
                }
            }
        }
        for (Stmt *C : S->children())
            if (C) VisitS(C);
    };

    VisitS(Body);
}

// ============================================================
// HSMFunctionAnalyzer
// ============================================================

HSMFunctionAnalyzer::HSMFunctionAnalyzer(
    ASTContext &Ctx,
    const std::map<std::string, FunctionSummary> &Summaries,
    unsigned MaxSessions,
    std::vector<HSMIssue> &Issues)
    : Context(Ctx),
      Summaries(Summaries),
      MaxSessions(MaxSessions),
      Issues(Issues) {}

bool HSMFunctionAnalyzer::VisitFunctionDecl(FunctionDecl *FD) {
    if (!FD->hasBody())
        return true;
    analyzeFunctionBody(FD);
    return true;
}

void HSMFunctionAnalyzer::analyzeFunctionBody(FunctionDecl *FD) {
    std::map<std::string, bool> SessionOpen;
    std::map<std::string, unsigned> SessionOpenLine;
    std::map<std::string, std::string> SessionJobHandle;   // session -> hJob
    std::map<std::string, unsigned> SessionJobStartLine;   // session -> start line

    Stmt *Body = FD->getBody();
    if (!Body)
        return;

    analyzeStmt(FD, Body, false, -1,
                SessionOpen, SessionOpenLine,
                SessionJobHandle, SessionJobStartLine);
}

void HSMFunctionAnalyzer::analyzeStmt(
    FunctionDecl *FD,
    Stmt *S,
    bool InLoop,
    int LoopBound,
    std::map<std::string, bool> &SessionOpen,
    std::map<std::string, unsigned> &SessionOpenLine,
    std::map<std::string, std::string> &SessionJobHandle,
    std::map<std::string, unsigned> &SessionJobStartLine) {

    if (!S)
        return;

    // Loop: for(...)
    if (auto *FS = dyn_cast<ForStmt>(S)) {
        int Bound = tryExtractForBound(FS);
        for (Stmt *C : FS->children()) {
            if (!C) continue;
            analyzeStmt(FD, C, true,
                        (Bound >= 0 ? Bound : LoopBound),
                        SessionOpen, SessionOpenLine,
                        SessionJobHandle, SessionJobStartLine);
        }
        return;
    }

    // Loop: while(...) / do {...} while(...)
    if (isa<WhileStmt>(S) || isa<DoStmt>(S)) {
        int Bound = tryExtractWhileBound(S);
        for (Stmt *C : S->children()) {
            if (!C) continue;
            analyzeStmt(FD, C, true,
                        (Bound >= 0 ? Bound : LoopBound),
                        SessionOpen, SessionOpenLine,
                        SessionJobHandle, SessionJobStartLine);
        }
        return;
    }

    // Calls
    if (auto *CE = dyn_cast<CallExpr>(S)) {
        handleCall(FD, CE, InLoop, LoopBound,
                   SessionOpen, SessionOpenLine,
                   SessionJobHandle, SessionJobStartLine);
    }

    // Recurse children (normal flow)
    for (Stmt *C : S->children()) {
        if (!C) continue;
        analyzeStmt(FD, C, InLoop, LoopBound,
                    SessionOpen, SessionOpenLine,
                    SessionJobHandle, SessionJobStartLine);
    }
}

void HSMFunctionAnalyzer::handleCall(
    FunctionDecl *FD,
    CallExpr *CE,
    bool InLoop,
    int LoopBound,
    std::map<std::string, bool> &SessionOpen,
    std::map<std::string, unsigned> &SessionOpenLine,
    std::map<std::string, std::string> &SessionJobHandle,
    std::map<std::string, unsigned> &SessionJobStartLine) {

    std::string Name = getCallName(CE);
    SourceLocation Loc = CE->getExprLoc();
    std::string File = getSourceFile(Context, Loc);
    unsigned Line = getSourceLine(Context, Loc);
    std::string FuncName = FD->getNameAsString();

    // 1) ecy_hsm_Csai_OpenSession()
    if (Name == SESSION_OPEN) {
        // 5.1.6.1: Exceeding session limit inside loop
        if (InLoop) {
            if (LoopBound >= 0 && static_cast<unsigned>(LoopBound) > MaxSessions) {
                Issues.emplace_back(
                    HSMIssue::Error,
                    "SESSION_LIMIT_EXCEEDED_IN_LOOP",
                    "ecy_hsm_Csai_OpenSession() inside loop with bound " +
                        std::to_string(LoopBound) +
                        " > maxSessions=" + std::to_string(MaxSessions),
                    File, Line, FuncName);
            } else {
                Issues.emplace_back(
                    HSMIssue::Warn,
                    "OPENSESSION_IN_LOOP",
                    "ecy_hsm_Csai_OpenSession() inside a loop; "
                    "possible run-time session limit risk.",
                    File, Line, FuncName);
            }
        }

        // 5.1.6.2: Session handle overwrite (leak)
        std::string LHS = getLHSOfAssignment(Context, CE);
        if (!LHS.empty()) {
            if (SessionOpen[LHS]) {
                unsigned OldLine = SessionOpenLine[LHS];
                std::string msg =
                    "Session '" + LHS + "' was already open (opened at line " +
                    std::to_string(OldLine) +
                    ") and is overwritten by a new OpenSession here. "
                    "The old session becomes unreachable (session leak).";
                Issues.emplace_back(
                    HSMIssue::Error,
                    "SESSION_HANDLE_OVERWRITE",
                    msg, File, Line, FuncName);
            }
            SessionOpen[LHS] = true;
            SessionOpenLine[LHS] = Line;
        }
        return;
    }

    // 2) CloseSession / CloseSessionAsync
    if (Name == SESSION_CLOSE || Name == SESSION_CLOSE_ASYNC) {
        if (CE->getNumArgs() >= 1) {
            std::string s =
                getVarNameFromExpr(CE->getArg(0)->IgnoreParenImpCasts());
            if (!s.empty())
                SessionOpen[s] = false;
        }
        return;
    }

    // 3) PollHandle
    if (Name == POLL_HANDLE) {
        if (CE->getNumArgs() >= 1) {
            std::string h =
                getVarNameFromExpr(CE->getArg(0)->IgnoreParenImpCasts());
            if (!h.empty()) {
                // Any session using this handle is now "no active job"
                for (auto &kv : SessionJobHandle) {
                    if (kv.second == h) {
                        kv.second.clear();
                    }
                }
            }
        }
        return;
    }

    // 4) Job start APIs (HashStart, MacVerifyFast, etc.)
    if (JOB_START_APIS.count(Name) > 0) {
        if (CE->getNumArgs() >= 1) {
            std::string s =
                getVarNameFromExpr(CE->getArg(0)->IgnoreParenImpCasts());

            // try to find &hJob parameter
            std::string hName = "<unknown>";
            for (unsigned i = 0; i < CE->getNumArgs(); ++i) {
                Expr *Arg = CE->getArg(i)->IgnoreParenImpCasts();
                if (auto *UO = dyn_cast<UnaryOperator>(Arg)) {
                    if (UO->getOpcode() == UO_AddrOf) {
                        hName = getVarNameFromExpr(
                            UO->getSubExpr()->IgnoreParenImpCasts());
                    }
                }
            }

            if (!s.empty()) {
                // 5.1.6.3: Reusing busy session for a new job
                auto it = SessionJobHandle.find(s);
                if (it != SessionJobHandle.end() && !it->second.empty()) {
                    unsigned startLine = SessionJobStartLine[s];
                    std::string msg =
                        "Session '" + s + "' already has an active job with handle '" +
                        it->second + "' started at line " +
                        std::to_string(startLine) +
                        ". New job (" + Name +
                        ") started here without polling/completing the previous job. "
                        "Rule: only one active job per session.";
                    Issues.emplace_back(
                        HSMIssue::Error,
                        "SESSION_REUSE_WITH_ACTIVE_JOB",
                        msg, File, Line, FuncName);
                }
                SessionJobHandle[s] = hName;
                SessionJobStartLine[s] = Line;
            }
        }
        return;
    }

    // 5) User wrapper with summary (close(s), pollJob(h), etc.)
    auto sit = Summaries.find(Name);
    if (sit != Summaries.end()) {
        const FunctionSummary &FS = sit->second;
        unsigned n = CE->getNumArgs();

        // wrapper closing sessions
        for (unsigned idx : FS.CloseParamIndices) {
            if (idx < n) {
                std::string s =
                    getVarNameFromExpr(CE->getArg(idx)->IgnoreParenImpCasts());
                if (!s.empty())
                    SessionOpen[s] = false;
            }
        }

        // wrapper polling handles
        for (unsigned idx : FS.PollParamIndices) {
            if (idx < n) {
                std::string h =
                    getVarNameFromExpr(CE->getArg(idx)->IgnoreParenImpCasts());
                if (!h.empty()) {
                    for (auto &kv : SessionJobHandle) {
                        if (kv.second == h)
                            kv.second.clear();
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------
// Helper implementations
// ------------------------------------------------------------

std::string HSMFunctionAnalyzer::getCallName(const CallExpr *CE) {
    if (const FunctionDecl *FD = CE->getDirectCallee())
        return FD->getNameAsString();
    return "";
}

std::string HSMFunctionAnalyzer::getSourceFile(const ASTContext &Ctx,
                                               SourceLocation Loc) {
    const SourceManager &SM = Ctx.getSourceManager();
    PresumedLoc PLoc = SM.getPresumedLoc(Loc);
    if (!PLoc.isValid())
        return "<invalid>";
    return PLoc.getFilename();
}

unsigned HSMFunctionAnalyzer::getSourceLine(const ASTContext &Ctx,
                                            SourceLocation Loc) {
    const SourceManager &SM = Ctx.getSourceManager();
    PresumedLoc PLoc = SM.getPresumedLoc(Loc);
    if (!PLoc.isValid())
        return 0;
    return PLoc.getLine();
}

std::string HSMFunctionAnalyzer::getVarNameFromExpr(const Expr *E) {
    if (!E)
        return "";
    E = E->IgnoreParenImpCasts();
    if (auto *DRE = dyn_cast<DeclRefExpr>(E)) {
        if (const ValueDecl *VD = DRE->getDecl())
            return VD->getNameAsString();
    }
    return "";
}

// Try to find "lhs =" for calls like:  s = ecy_hsm_Csai_OpenSession();
std::string HSMFunctionAnalyzer::getLHSOfAssignment(
    const ASTContext &Ctx,
    const CallExpr *Call) {

    const SourceManager &SM = Ctx.getSourceManager();
    SourceLocation Loc = Call->getExprLoc();
    if (!Loc.isValid())
        return "";

    PresumedLoc PLoc = SM.getPresumedLoc(Loc);
    if (!PLoc.isValid())
        return "";

    FileID FID = SM.translateFile(
        SM.getFileManager().getFile(PLoc.getFilename()));
    if (FID.isInvalid())
        return "";

    unsigned line = PLoc.getLine();
    SourceLocation lineStart = SM.translateLineCol(FID, line, 1);
    if (!lineStart.isValid())
        return "";

    SourceLocation callStart = Call->getBeginLoc();
    if (!callStart.isValid())
        return "";

    const char *begin = SM.getCharacterData(lineStart);
    const char *callPtr = SM.getCharacterData(callStart);
    if (callPtr <= begin)
        return "";

    std::string prefix(begin, callPtr - begin);
    std::size_t eqPos = prefix.rfind('=');
    if (eqPos == std::string::npos)
        return "";

    std::string left = prefix.substr(0, eqPos);
    while (!left.empty() && isspace(static_cast<unsigned char>(left.back())))
        left.pop_back();

    std::size_t i = left.size();
    while (i > 0 &&
           (isalnum(static_cast<unsigned char>(left[i - 1])) ||
            left[i - 1] == '_')) {
        --i;
    }
    if (i == left.size())
        return "";
    return left.substr(i);
}

// Extract approximate numeric bound from for-loop condition
int HSMFunctionAnalyzer::tryExtractForBound(const ForStmt *FS) {
    if (!FS)
        return -1;
    const Expr *Cond = FS->getCond();
    if (!Cond)
        return -1;

    const SourceManager &SM = Context.getSourceManager();
    SourceLocation B = Cond->getBeginLoc();
    SourceLocation E = Cond->getEndLoc();
    if (!B.isValid() || !E.isValid())
        return -1;

    std::string txt = Lexer::getSourceText(
        CharSourceRange::getTokenRange(B, E),
        SM, Context.getLangOpts()).str();

    if (txt.empty())
        return -1;

    std::regex pat1(R"(<\s*(\d+))");
    std::regex pat2(R"(<=\s*(\d+))");
    std::regex pat3(R"((\d+)\s*>)");
    std::regex pat4(R"((\d+)\s*>=)");
    std::smatch m;

    if (std::regex_search(txt, m, pat1) && m.size() > 1)
        return std::stoi(m[1].str());
    if (std::regex_search(txt, m, pat2) && m.size() > 1)
        return std::stoi(m[1].str());
    if (std::regex_search(txt, m, pat3) && m.size() > 1)
        return std::stoi(m[1].str());
    if (std::regex_search(txt, m, pat4) && m.size() > 1)
        return std::stoi(m[1].str());

    return -1;
}

// Same idea for while / do while
int HSMFunctionAnalyzer::tryExtractWhileBound(const Stmt *WhileOrDo) {
    const Expr *Cond = nullptr;
    if (auto *WS = dyn_cast<WhileStmt>(WhileOrDo))
        Cond = WS->getCond();
    else if (auto *DS = dyn_cast<DoStmt>(WhileOrDo))
        Cond = DS->getCond();
    else
        return -1;

    if (!Cond)
        return -1;

    const SourceManager &SM = Context.getSourceManager();
    SourceLocation B = Cond->getBeginLoc();
    SourceLocation E = Cond->getEndLoc();
    if (!B.isValid() || !E.isValid())
        return -1;

    std::string txt = Lexer::getSourceText(
        CharSourceRange::getTokenRange(B, E),
        SM, Context.getLangOpts()).str();

    if (txt.empty())
        return -1;

    std::regex pat1(R"(<\s*(\d+))");
    std::regex pat2(R"(<=\s*(\d+))");
    std::regex pat3(R"((\d+)\s*>)");
    std::regex pat4(R"((\d+)\s*>=)");
    std::smatch m;

    if (std::regex_search(txt, m, pat1) && m.size() > 1)
        return std::stoi(m[1].str());
    if (std::regex_search(txt, m, pat2) && m.size() > 1)
        return std::stoi(m[1].str());
    if (std::regex_search(txt, m, pat3) && m.size() > 1)
        return std::stoi(m[1].str());
    if (std::regex_search(txt, m, pat4) && m.size() > 1)
        return std::stoi(m[1].str());

    return -1;
}

// ============================================================
// HSMASTConsumer / FrontendAction
// ============================================================

HSMASTConsumer::HSMASTConsumer(
    ASTContext &Ctx,
    unsigned MaxSessions,
    std::vector<HSMIssue> &GlobalIssues)
    : Context(Ctx),
      MaxSessions(MaxSessions),
      GlobalIssues(GlobalIssues) {}

void HSMASTConsumer::HandleTranslationUnit(ASTContext &Ctx) {
    std::map<std::string, FunctionSummary> Summaries;
    SummaryCollectorVisitor SCV(Ctx, Summaries);
    SCV.TraverseDecl(Ctx.getTranslationUnitDecl());

    std::vector<HSMIssue> LocalIssues;
    HSMFunctionAnalyzer Analyzer(Ctx, Summaries, MaxSessions, LocalIssues);
    Analyzer.TraverseDecl(Ctx.getTranslationUnitDecl());

    // append local issues into global vector (shared across TUs)
    GlobalIssues.insert(GlobalIssues.end(), LocalIssues.begin(), LocalIssues.end());
}

std::unique_ptr<ASTConsumer>
HSMFrontendAction::CreateASTConsumer(
    CompilerInstance &CI, llvm::StringRef InFile) {
    return std::make_unique<HSMASTConsumer>(
        CI.getASTContext(), MaxSessions, GlobalIssues);
}
