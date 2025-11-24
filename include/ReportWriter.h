#ifndef HSM_ANALYZER_REPORTWRITER_H
#define HSM_ANALYZER_REPORTWRITER_H

#include "SessionAnalyzer.h"
#include <string>
#include <vector>

class ReportWriter {
public:
    static bool writeJSON(const std::string &Path,
                          const std::vector<HSMIssue> &Issues);

    static bool writeHTML(const std::string &Path,
                          const std::vector<HSMIssue> &Issues);
};

#endif // HSM_ANALYZER_REPORTWRITER_H
