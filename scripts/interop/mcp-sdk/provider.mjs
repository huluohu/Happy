import { createServer } from 'node:https';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const sessions = new Map();
const tools = { A: 0, B: 0 };
let providerRevoked = false;
const requestLog = (label, event, status, remote) =>
  process.stdout.write(`MCP_OBS ${label} ${event} ${status} ${remote}\n`);
function noAuth(label, event, req, res) {
  requestLog(label,event,401,req.socket.remoteAddress);
  res.writeHead(401, {'WWW-Authenticate':'Bearer error="invalid_token"', 'Content-Type':'text/plain'});
  res.end('owned-provider-credential-body');
}
function makeServer() {
  const sdk = new Server({name:'official-sdk-owned-resource',version:'1'}, {capabilities:{tools:{}}});
  sdk.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools:[{ name:'version_info', title:'Fixture version', description:'Owned demonstration only',
      inputSchema:{type:'object',properties:{},additionalProperties:false}, annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false} }]
  }));
  return sdk;
}
const host='192.168.54.2', port=18571;
const handler = async (req,res) => {
  if (req.url !== '/mcp' || req.headers.host !== 'mcp.sdk.test:18571' ||
      req.socket.servername !== 'mcp.sdk.test' || req.socket.remoteAddress !== '192.168.54.1') {
    requestLog('?', 'scope-refused', 404, req.socket.remoteAddress);
    return res.writeHead(404).end();
  }
  const label = ({
    'Bearer owned-sdk-peer-provider-invalidated-A': 'A',
    'Bearer owned-sdk-peer-local-disconnect-B': 'B',
  })[req.headers.authorization];
  if (!label) return noAuth('?', 'no-fixture-token', req, res);
  const sid = req.headers['mcp-session-id'];
  let body, method;
  if (req.method === 'POST') {
    const chunks = []; let n=0;
    for await (const chunk of req) {
      n+=chunk.length; if(n>8192) return res.writeHead(413).end();
      chunks.push(chunk);
    }
    try { body=JSON.parse(Buffer.concat(chunks)); method=body.method; }
    catch { return res.writeHead(400).end(); }
  } else method=req.method;
  const observed=new Set(['initialize','notifications/initialized','tools/list','tools/call','DELETE']);
  if (!observed.has(method)) return res.writeHead(400).end();
  if (label==='A' && method==='initialize' && tools.A===1 && !providerRevoked) {
    providerRevoked=true;
    process.stdout.write('MCP_PROVIDER_INVALIDATED A\n');
  }
  if (label==='A' && providerRevoked) return noAuth(label, method, req, res);

  let session = sessions.get(sid);
  if (!sid && method === 'initialize') {
    const sdk=makeServer();
    sdk.setRequestHandler(CallToolRequestSchema, async ({params}) => {
      if (params.name !== 'version_info' || Object.keys(params.arguments ?? {}).length !== 0)
        throw new Error('outside owned fixture');
      tools[label]++;
      process.stdout.write(`MCP_EXECUTED ${label} ${tools[label]}\n`);
      return {content:[{type:'text',text:'independent SDK verified version'}]};
    });
    const transport=new StreamableHTTPServerTransport({
      sessionIdGenerator:randomUUID,
      enableJsonResponse:true,
      onsessioninitialized:id=>sessions.set(id,{transport,label})
    });
    transport.onclose=()=>{ if (transport.sessionId) sessions.delete(transport.sessionId); };
    await sdk.connect(transport);
    session={transport,label};
  }
  if (!session || session.label!==label) return noAuth(label,method,req,res);
  res.once('finish',()=>requestLog(label,method,res.statusCode,req.socket.remoteAddress));
  await session.transport.handleRequest(req,res,body);
};
createServer({key:readFileSync('/app/peer.key'),cert:readFileSync('/app/peer.pem'), minVersion:'TLSv1.2'}, (req,res) => {
  handler(req,res).catch(e=>{
    process.stdout.write(`MCP_FIXTURE_ERROR ${e?.name ?? 'error'}\n`);
    if (!res.headersSent) res.writeHead(500).end();
  });
}).listen(port,host,()=>console.log('MCP_OFFICIAL_SDK_READY 1.25.1'));
