const vscode = require('vscode');
const { execFile } = require('child_process');
const path = require('path');

let diagnosticCollection;

function severityFromString(sev) {
  const s = (sev || '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') return vscode.DiagnosticSeverity.Error;
  if (s === 'MEDIUM') return vscode.DiagnosticSeverity.Warning;
  return vscode.DiagnosticSeverity.Information;
}

function scanDocument(doc) {
  if (!doc || doc.uri.scheme !== 'file') return;
  const cfg = vscode.workspace.getConfiguration('codeshield');
  const py = cfg.get('pythonPath', 'python');
  const filePath = doc.uri.fsPath;
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  const cwd = folder ? folder.uri.fsPath : path.dirname(filePath);

  execFile(py, ['-m', 'codeshield', 'scan', '--file', filePath, '--repo', cwd, '--format', 'json'], { cwd, timeout: 15000 }, (err, stdout) => {
    if (!stdout || !stdout.trim()) return;
    let parsed;
    try {
      parsed = JSON.parse(stdout);
    } catch {
      return;
    }
    const findings = parsed.findings || [];
    const diags = findings.map((f) => {
      const lineIdx = Math.max(0, (f.line || 1) - 1);
      const lineText = lineIdx < doc.lineCount ? doc.lineAt(lineIdx).text : '';
      const range = new vscode.Range(lineIdx, 0, lineIdx, Math.max(1, lineText.length));
      const msg = `[${f.cwe_id}] ${f.title}\nFix: ${f.fix || 'Review flagged line.'}\n(source: ${f.source} | id: ${f.fingerprint || ''})`;
      const diag = new vscode.Diagnostic(range, msg, severityFromString(f.severity));
      diag.source = 'CodeShield';
      diag.code = f.rule_id || f.cwe_id;
      return diag;
    });
    diagnosticCollection.set(doc.uri, diags);
  });
}

function activate(context) {
  diagnosticCollection = vscode.languages.createDiagnosticCollection('codeshield');
  context.subscriptions.push(diagnosticCollection);

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (vscode.workspace.getConfiguration('codeshield').get('scanOnSave', true)) {
        scanDocument(doc);
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('codeshield.scanCurrentFile', () => {
      const editor = vscode.window.activeTextEditor;
      if (editor) scanDocument(editor.document);
    })
  );
}

function deactivate() {
  if (diagnosticCollection) diagnosticCollection.dispose();
}

module.exports = { activate, deactivate };
