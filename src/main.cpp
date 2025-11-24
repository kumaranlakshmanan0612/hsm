#include "SessionAnalyzer.h"
#include "ReportWriter.h"

#include "clang/Tooling/CommonOptionsParser.h"
#include "clang/Tooling/Tooling.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/raw_ostream.h"

using namespace clang;
using namespace clang::tooling;

static llvm::cl::OptionCategory HSMToolCategory("hsm-analyzer options");

static llvm::cl::opt<unsigned> MaxSessionsOpt(
    "max-sessions",
    llvm::cl::desc("Maximum supported concurrent HSM sessions (e.g. 6, 16)"),
    llvm::cl::init(6),
    llvm::cl::cat(HSMToolCategory));

static llvm::cl::opt<std::string> JsonOutOpt(
    "json-out",
    llvm::cl::desc("Optional JSON report file"),
    llvm::cl::init(""),
    llvm::cl::cat(HSMToolCategory));

static llvm::cl::opt<std::string> HtmlOutOpt(
    "html-out",
    llvm::cl::desc("Optional HTML report file"),
    llvm::cl::init(""),
    llvm::cl::cat(HSMToolCategory));

int main(int argc, const char **argv) {
    llvm::InitLLVM X(argc, argv);
    llvm::InitializeAllTargetInfos();
    llvm::InitializeAllTargets();
    llvm::InitializeAllTargetMCs();
    llvm::InitializeAllAsmParsers();
    llvm::InitializeAllAsmPrinters();

    auto ExpectedParser =
        CommonOptionsParser::create(argc, argv, HSMToolCategory);
    if (!ExpectedParser) {
        llvm::errs() << ExpectedParser.takeError();
        return 1;
    }
    CommonOptionsParser &OptionsParser = ExpectedParser.get();

    ClangTool Tool(OptionsParser.getCompilations(),
                   OptionsParser.getSourcePathList());

    unsigned MaxSessions = MaxSessionsOpt;
    std::vector<HSMIssue> AllIssues;

    HSMFrontendActionFactory Factory(MaxSessions, AllIssues);
    int Result = Tool.run(&Factory);
    if (Result != 0) {
        llvm::errs() << "ClangTool execution failed with code " << Result << "\n";
    }

    llvm::outs() << "================ HSM MISUSE REPORT ================\n";
    llvm::outs() << "Files analyzed : "
                 << OptionsParser.getSourcePathList().size() << "\n";
    llvm::outs() << "Total issues   : " << AllIssues.size() << "\n";
    llvm::outs() << "Max sessions   : " << MaxSessions << "\n";
    llvm::outs() << "===================================================\n\n";

    for (const auto &I : AllIssues) {
        llvm::outs() << I.File << ":" << I.Line
                     << " [" << I.levelString() << "] "
                     << I.Type << " in function " << I.Function << ":\n"
                     << "    " << I.Message << "\n";
    }

    if (!JsonOutOpt.empty()) {
        if (ReportWriter::writeJSON(JsonOutOpt, AllIssues)) {
            llvm::outs() << "JSON report written to: " << JsonOutOpt << "\n";
        } else {
            llvm::errs() << "Failed to write JSON report: " << JsonOutOpt << "\n";
        }
    }

    if (!HtmlOutOpt.empty()) {
        if (ReportWriter::writeHTML(HtmlOutOpt, AllIssues)) {
            llvm::outs() << "HTML report written to: " << HtmlOutOpt << "\n";
        } else {
            llvm::errs() << "Failed to write HTML report: " << HtmlOutOpt << "\n";
        }
    }

    return Result;
}
