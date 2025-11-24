#ifndef HSM_ANALYZER_SESSIONANALYZER_H
#define HSM_ANALYZER_SESSIONANALYZER_H

#include "clang/AST/AST.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendAction.h"
#include "clang/Tooling/Tooling.h"

#include <map>
#include <set>
#include <string>
#include <vector>

struct HSMIssue {
    enum Level { Info, Warn, Error };

    Level LevelVal;
    std::string Type;
    std::string Message;
    std::string File;
    unsigned Line;
    std::string Function;

    HSMIssue(Level L,
             std::string T,
             std::string M,
             std::string F,
             unsigned Ln,
             std::string Fn)
        : LevelVal(L),
          Type(std::move(T)),
          Message(std::move(M)),
          File(std::move(F)),
          Line(Ln),
          Function(std::move(Fn)) {}

    std::string levelString() const {
        switch (LevelVal) {
        case Error: return "ERROR";
        case Warn:  return "WARN";
        case Info:  return "INFO";
        }
        return "INFO";
    }
};

/// Summary of a wrapper function like:
///   void close(ecy_hsm_Csai_session_t s) { CloseSession(s); }
/// so that call-sites of close() can be treated as CloseSession.
struct FunctionSummary {
    std::set<unsigned> CloseParamIndices;  // params that are session for CloseSession/Async
    std::set<unsigned> PollParamIndices;   // params that are handle for PollHandle
};

/// Pass 1: collect summaries for wrapper functions
class SummaryCollectorVisitor
    : public clang::RecursiveASTVisitor<SummaryCollectorVisitor> {
public:
    SummaryCollectorVisitor(
        clang::ASTContext &Ctx,
        std::map<std::string, FunctionSummary> &Summaries);

    bool VisitFunctionDecl(clang::FunctionDecl *FD);

private:
    clang::ASTContext &Context;
    std::map<std::string, FunctionSummary> &Summaries;

    void collectFromBody(clang::FunctionDecl *FD, FunctionSummary &FS);
};

/// Pass 2: full per-function HSM analysis (session, jobs, loops)
class HSMFunctionAnalyzer
    : public clang::RecursiveASTVisitor<HSMFunctionAnalyzer> {
public:
    HSMFunctionAnalyzer(
        clang::ASTContext &Ctx,
        const std::map<std::string, FunctionSummary> &Summaries,
        unsigned MaxSessions,
        std::vector<HSMIssue> &Issues);

    bool VisitFunctionDecl(clang::FunctionDecl *FD);

private:
    clang::ASTContext &Context;
    const std::map<std::string, FunctionSummary> &Summaries;
    unsigned MaxSessions;
    std::vector<HSMIssue> &Issues;

    void analyzeFunctionBody(clang::FunctionDecl *FD);

    void analyzeStmt(
        clang::FunctionDecl *FD,
        clang::Stmt *S,
        bool InLoop,
        int LoopBound,
        std::map<std::string, bool> &SessionOpen,
        std::map<std::string, unsigned> &SessionOpenLine,
        std::map<std::string, std::string> &SessionJobHandle,
        std::map<std::string, unsigned> &SessionJobStartLine);

    void handleCall(
        clang::FunctionDecl *FD,
        clang::CallExpr *CE,
        bool InLoop,
        int LoopBound,
        std::map<std::string, bool> &SessionOpen,
        std::map<std::string, unsigned> &SessionOpenLine,
        std::map<std::string, std::string> &SessionJobHandle,
        std::map<std::string, unsigned> &SessionJobStartLine);

    // Helpers
    static std::string getCallName(const clang::CallExpr *CE);
    static std::string getSourceFile(const clang::ASTContext &Ctx,
                                     clang::SourceLocation Loc);
    static unsigned getSourceLine(const clang::ASTContext &Ctx,
                                  clang::SourceLocation Loc);
    static std::string getVarNameFromExpr(const clang::Expr *E);
    static std::string getLHSOfAssignment(const clang::ASTContext &Ctx,
                                          const clang::CallExpr *Call);
    static int tryExtractForBound(const clang::ForStmt *FS);
    static int tryExtractWhileBound(const clang::Stmt *WhileOrDo);
};

/// ASTConsumer: ties both passes together for each translation unit
class HSMASTConsumer : public clang::ASTConsumer {
public:
    HSMASTConsumer(
        clang::ASTContext &Ctx,
        unsigned MaxSessions,
        std::vector<HSMIssue> &GlobalIssues);

    void HandleTranslationUnit(clang::ASTContext &Ctx) override;

private:
    clang::ASTContext &Context;
    unsigned MaxSessions;
    std::vector<HSMIssue> &GlobalIssues;
};

class HSMFrontendAction : public clang::ASTFrontendAction {
public:
    HSMFrontendAction(unsigned MaxSessions,
                      std::vector<HSMIssue> &GlobalIssues)
        : MaxSessions(MaxSessions),
          GlobalIssues(GlobalIssues) {}

    std::unique_ptr<clang::ASTConsumer> CreateASTConsumer(
        clang::CompilerInstance &CI,
        llvm::StringRef InFile) override;

private:
    unsigned MaxSessions;
    std::vector<HSMIssue> &GlobalIssues;
};

class HSMFrontendActionFactory
    : public clang::tooling::FrontendActionFactory {
public:
    HSMFrontendActionFactory(unsigned MaxSessions,
                             std::vector<HSMIssue> &GlobalIssues)
        : MaxSessions(MaxSessions),
          GlobalIssues(GlobalIssues) {}

    std::unique_ptr<clang::FrontendAction> create() override {
        return std::make_unique<HSMFrontendAction>(MaxSessions, GlobalIssues);
    }

private:
    unsigned MaxSessions;
    std::vector<HSMIssue> &GlobalIssues;
};

#endif // HSM_ANALYZER_SESSIONANALYZER_H
