export function evidenceReadCommand(
  artifactPath,
  { execPath = process.execPath, platform = process.platform } = {},
) {
  const encodedPath = Buffer.from(artifactPath).toString("base64");
  const script = `const fs=require('node:fs');const e=JSON.parse(fs.readFileSync(Buffer.from('${encodedPath}','base64').toString('utf8'),'utf8'));console.log(JSON.stringify({REA_CLIENT_FIXTURE:JSON.stringify(e.normalized_result).includes('REA_CLIENT_FIXTURE'),evidence_id:e.evidence_id,graph_nodes:e.normalized_result.graph.nodes.length}));`;
  const encodedScript = Buffer.from(script).toString("base64");
  const nodeCommand =
    platform === "win32" ? "node" : `'${execPath.replaceAll("'", "'\"'\"'")}'`;
  return `${nodeCommand} -e "eval(Buffer.from('${encodedScript}','base64').toString('utf8'))"`;
}
