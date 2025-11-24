#include "ReportWriter.h"

#include <fstream>
#include <sstream>

// Simple JSON escaper
static std::string escapeJSON(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b";  break;
        case '\f': out += "\\f";  break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                std::ostringstream oss;
                oss << "\\u" << std::hex << (int)(unsigned char)c;
                out += oss.str();
            } else {
                out += c;
            }
        }
    }
    return out;
}

bool ReportWriter::writeJSON(const std::string &Path,
                             const std::vector<HSMIssue> &Issues) {
    std::ofstream ofs(Path);
    if (!ofs.is_open())
        return false;

    ofs << "[\n";
    for (size_t i = 0; i < Issues.size(); ++i) {
        const auto &I = Issues[i];
        ofs << "  {\n";
        ofs << "    \"file\": \"" << escapeJSON(I.File) << "\",\n";
        ofs << "    \"line\": " << I.Line << ",\n";
        ofs << "    \"function\": \"" << escapeJSON(I.Function) << "\",\n";
        ofs << "    \"level\": \"" << escapeJSON(I.levelString()) << "\",\n";
        ofs << "    \"type\": \"" << escapeJSON(I.Type) << "\",\n";
        ofs << "    \"message\": \"" << escapeJSON(I.Message) << "\"\n";
        ofs << "  }";
        if (i + 1 < Issues.size())
            ofs << ",";
        ofs << "\n";
    }
    ofs << "]\n";
    return true;
}

bool ReportWriter::writeHTML(const std::string &Path,
                             const std::vector<HSMIssue> &Issues) {
    std::ofstream ofs(Path);
    if (!ofs.is_open())
        return false;

    ofs <<
R"(<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>CycurHSM Static Analysis Report</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 20px; }
    h1 { color: #1b3b5a; }
    #controls { margin-bottom: 10px; }
    table { border-collapse: collapse; width: 100%; }
    th, td { border: 1px solid #ddd; padding: 4px 6px; font-size: 13px; }
    th { background: #eef; cursor: pointer; }
    tr.error { background: #ffecec; }
    tr.warn  { background: #fff6e5; }
    tr.info  { background: #eef7ff; }
    .level-tag { font-weight: bold; }
    .level-ERROR { color: #c0392b; }
    .level-WARN  { color: #e67e22; }
    .level-INFO  { color: #2980b9; }
  </style>
</head>
<body>
  <h1>CycurHSM Static Analysis Report</h1>
  <div id="controls">
    <label>Search: <input type="text" id="searchBox" placeholder="Filter by file/type/message..."></label>
    &nbsp;&nbsp;
    <label><input type="checkbox" id="showError" checked> ERROR</label>
    <label><input type="checkbox" id="showWarn" checked> WARN</label>
    <label><input type="checkbox" id="showInfo" checked> INFO</label>
  </div>
  <table id="issuesTable">
    <thead>
      <tr>
        <th>File</th>
        <th>Line</th>
        <th>Function</th>
        <th>Level</th>
        <th>Type</th>
        <th>Message</th>
      </tr>
    </thead>
    <tbody>
)";

    for (const auto &I : Issues) {
        std::string lvl = I.levelString();
        std::string cls =
            (lvl == "ERROR" ? "error" :
             lvl == "WARN"  ? "warn"  : "info");

        ofs << "      <tr class=\"" << cls << "\">\n";
        ofs << "        <td>" << escapeJSON(I.File) << "</td>\n";
        ofs << "        <td>" << I.Line << "</td>\n";
        ofs << "        <td>" << escapeJSON(I.Function) << "</td>\n";
        ofs << "        <td><span class=\"level-tag level-" << lvl << "\">"
            << lvl << "</span></td>\n";
        ofs << "        <td>" << escapeJSON(I.Type) << "</td>\n";
        ofs << "        <td>" << escapeJSON(I.Message) << "</td>\n";
        ofs << "      </tr>\n";
    }

    ofs <<
R"(    </tbody>
  </table>

  <script>
    (function() {
      const searchBox = document.getElementById('searchBox');
      const showError = document.getElementById('showError');
      const showWarn  = document.getElementById('showWarn');
      const showInfo  = document.getElementById('showInfo');
      const table     = document.getElementById('issuesTable');
      const rows      = table.getElementsByTagName('tr');

      function matches(text, q) {
        return text.toLowerCase().indexOf(q.toLowerCase()) !== -1;
      }

      function applyFilter() {
        const q  = searchBox.value.trim().toLowerCase();
        const e  = showError.checked;
        const w  = showWarn.checked;
        const i  = showInfo.checked;

        for (let r = 1; r < rows.length; ++r) {
          const row = rows[r];
          const cls = row.className;
          let lvlOk = false;
          if (cls.indexOf('error') !== -1 && e) lvlOk = true;
          if (cls.indexOf('warn')  !== -1 && w) lvlOk = true;
          if (cls.indexOf('info')  !== -1 && i) lvlOk = true;

          const txt = row.innerText || row.textContent;
          const searchOk = (q === '') || matches(txt, q);

          row.style.display = (lvlOk && searchOk) ? '' : 'none';
        }
      }

      searchBox.addEventListener('keyup',  applyFilter);
      showError.addEventListener('change', applyFilter);
      showWarn.addEventListener('change',  applyFilter);
      showInfo.addEventListener('change',  applyFilter);
    })();
  </script>
</body>
</html>
)";
    return true;
}
