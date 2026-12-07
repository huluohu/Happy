/* Isolated, synthetic consent and official SDK resource witness. No real accounts, listeners, or credentials. */
import { createServer } from "node:https";
import { readFileSync } from "node:fs";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const [port, manager, certificate, key, mode] = process.argv.slice(2);
if (!/^[1-9]\d{3,4}$/.test(port) || !/^https:\/\/localhost:\d{4,5}$/.test(manager) || !["provider", "local", "happy-approval", "reauthorize"].includes(mode)) throw Error("owned fixture only");
const issuer="https://127.0.0.1:"+port;
const resource=issuer+"/mcp";
const callback=manager+"/api/mcp/external/oauth/callback";
const scope="tools:read", client="owned-browser-reader";
const pending=new Map(), codes=new Map(), grants=new Map(), sessions=new Map();
let tools=0, initialize=0, exchange=0, approvals=0, denials=0, refuses=0;
let manualRequests=0;
if(mode==="happy-approval") grants.set("owned-manual-reader-token-fixture",{resource,active:true,scope});

const opaque=()=>randomBytes(24).toString("base64url");
function reply(res,status,type,data) {
 res.writeHead(status,{"Content-Type":type,"Cache-Control":"no-store","Referrer-Policy":type.startsWith("text/html")?"same-origin":"no-referrer",
  "Content-Security-Policy":`default-src 'none'; frame-ancestors 'none'; form-action 'self' ${manager}`,"X-Content-Type-Options":"nosniff"});
 res.end(data);
}
const json=(res,status,body)=>reply(res,status,"application/json",JSON.stringify(body));
const html=(res,value)=>reply(res,200,"text/html; charset=utf-8","<!doctype html><html><title>Owned MCP provider consent</title>"+value+"</html>");
async function payload(req) {
 const chunks=[];let n=0;
 for await(const chunk of req){n+=chunk.length;if(n>8192)throw Error("bounded body");chunks.push(chunk);}
 return Buffer.concat(chunks).toString();
}
function callbackTo(res, saved, response) {
 res.writeHead(303,{Location:callback+"?"+new URLSearchParams({state:saved.state,iss:issuer,...response}),"Cache-Control":"no-store","Referrer-Policy":"no-referrer"});
 res.end();
}
async function serve(req,res){
 if(req.socket.remoteAddress!=="127.0.0.1" || req.headers.host!=="127.0.0.1:"+port || req.headers.cookie) return json(res,404,{error:"fixture boundary"});
 const u=new URL(req.url,issuer);
 if(req.method==="GET" && u.pathname==="/.well-known/oauth-authorization-server"){
  return json(res,200,{issuer,authorization_endpoint:issuer+"/authorize",token_endpoint:issuer+"/token",response_types_supported:["code"],
    code_challenge_methods_supported:["S256"],token_endpoint_auth_methods_supported:["none"],authorization_response_iss_parameter_supported:true});
 }
 if(req.method==="GET" && u.pathname==="/authorize") {
  const q=u.searchParams;
  if(q.size!==8 || q.get("resource")!==resource || q.get("redirect_uri")!==callback || q.get("scope")!==scope ||
    q.get("client_id")!==client || q.get("response_type")!=="code" || q.get("code_challenge_method")!=="S256" ||
    !/^[A-Za-z0-9_-]{43}$/.test(q.get("state")??"") || !/^[A-Za-z0-9_-]{43}$/.test(q.get("code_challenge")??"") || pending.size>4)
   return json(res,400,{error:"authorization binding"});
  const ticket=opaque();pending.set(ticket,{state:q.get("state"), challenge:q.get("code_challenge")});
  console.log("MCP_OAUTH_RESOURCE_AUTHORIZATION_BOUND");
  return html(res,`<h1>Owned provider consent</h1><p>Allow tools:read at the pre-registered resource?</p><form method="post" action="/consent"><input type="hidden" name="ticket" value="${ticket}"><button id="allow" name="decision" value="allow">Allow once</button><button id="deny" name="decision" value="deny">Deny</button></form>`);
 }
 if(req.method==="POST" && u.pathname==="/consent"){
  if(req.headers.origin!==issuer) { console.log("MCP_CONSENT_REJECTED_ORIGIN",req.headers.origin==="null"?"null":Boolean(req.headers.origin)); return json(res,403,{error:"origin"}); }
  const form=new URLSearchParams(await payload(req)), t=form.get("ticket"), decision=form.get("decision");
  const saved=pending.get(t);if(!saved || !["allow","deny"].includes(decision))return json(res,400,{error:"no pending consent"});
  pending.delete(t);
  if(decision==="deny"){denials++;console.log("MCP_PROVIDER_HUMAN_DENIED");return callbackTo(res,saved,{error:"access_denied"});}
  approvals++; const code=opaque(); codes.set(code,saved); console.log("MCP_PROVIDER_HUMAN_ALLOWED");
  return callbackTo(res,saved,{code});
 }
 if(req.method==="POST" && u.pathname==="/token") {
  const form=new URLSearchParams(await payload(req)), code=form.get("code"), saved=codes.get(code);
  if(!saved || req.headers.authorization || form.size!==6 || form.get("grant_type")!=="authorization_code" ||
    form.get("client_id")!==client || form.get("redirect_uri")!==callback || form.get("resource")!==resource ||
    createHash("sha256").update(form.get("code_verifier")??"").digest("base64url")!==saved.challenge)
    return json(res,400,{error:"token binding"});
  const lifetime=mode==="reauthorize" && exchange===0 ? 8 : 180;
  codes.delete(code); const token="owned-test-"+opaque();
  grants.set(token,{resource,active:true,scope,expires:Date.now()+lifetime*1000});
  exchange++;console.log("MCP_OAUTH_RESOURCE_TOKEN_BOUND");
  return json(res,200,{access_token:token,token_type:"Bearer",expires_in:lifetime,scope});
 }
 if(req.method==="GET" && u.pathname==="/fixture-managed-observation" && !u.search && mode==="happy-approval"){
  return json(res,200,{tools,requests:manualRequests});
 }
 if(req.method==="GET" && u.pathname==="/fixture-observation" && !u.search) {
  return json(res,200,{tools,initialize,exchange,approvals,denials,refuses,valid:[...grants.values()].filter(g=>g.active).length});
 }
 if(req.method==="GET" && u.pathname==="/fixture-revoke" && !u.search && mode==="provider"){
  return html(res,'<h1>Provider credential administration (fixture)</h1><form method="post" action="/fixture-revoke"><button id="revoke">Invalidate issued access</button></form>');
 }
 if(req.method==="POST" && u.pathname==="/fixture-revoke" && mode==="provider" && req.headers.origin===issuer) {
  for(const grant of grants.values())grant.active=false;
  console.log("MCP_PROVIDER_REVOKED");
  return html(res,'<p id="revoked">Issued access was invalidated.</p>');
 }
 if(req.method==="POST" && u.pathname==="/revoke"){
  const form=new URLSearchParams(await payload(req));const grant=grants.get(form.get("token"));
  if(grant&&form.get("client_id")===client)grant.active=false;
  return reply(res,200,"text/plain","");
 }
 if(u.pathname!=="/mcp" || u.search)return json(res,404,{error:"route"});
 if(mode==="happy-approval") manualRequests++;
 res.once("finish",()=>console.log("MCP_SDK_HTTP",req.method,res.statusCode));
 const bearer=req.headers.authorization?.replace(/^Bearer /,""), grant=grants.get(bearer);
 if(!grant || !grant.active || grant.expires<=Date.now() || grant.resource!==resource || grant.scope!==scope) {
  refuses++;res.setHeader("WWW-Authenticate",'Bearer error="invalid_token"');
  return json(res,401,{error:"invalid_token"});
 }
 let body;
 if(req.method==="POST") body=JSON.parse(await payload(req));
 if(body)console.log("MCP_SDK_METHOD",["initialize","notifications/initialized","tools/list","tools/call"].includes(body.method)?body.method:"unexpected");
 const sid=req.headers["mcp-session-id"];let session=sessions.get(sid);
 if(!sid && body?.method==="initialize"){
  initialize++;
  const sdk=new Server({name:"owned-oauth-sdk",version:"1"},{capabilities:{tools:{}}});
  sdk.setRequestHandler(ListToolsRequestSchema,async()=>({tools:[{name:"version_info",inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false}}]}));
  sdk.setRequestHandler(CallToolRequestSchema,async({params})=>{
   if(params.name!=="version_info"||Object.keys(params.arguments??{}).length!==0)throw Error("wrong fixture tool");
   tools++;return {content:[{type:"text",text:"Owned SDK confirmed one version read"}]};
  });
  const transport=new StreamableHTTPServerTransport({sessionIdGenerator:randomUUID, enableJsonResponse:true,onsessioninitialized:id=>sessions.set(id,{transport,bearer})});
  transport.onclose=()=>{if(transport.sessionId)sessions.delete(transport.sessionId);};
  await sdk.connect(transport);
  session={transport,bearer};
 }
 if(!session || session.bearer!==bearer)return json(res,401,{error:"invalid_session"});
 await session.transport.handleRequest(req,res,body);
}
createServer({key:readFileSync(key),cert:readFileSync(certificate),minVersion:"TLSv1.2"},(req,res)=>serve(req,res).catch(e=>{
 console.error("MCP_OWNED_FIXTURE_ERROR",e?.name);
 if(!res.headersSent)json(res,500,{error:"fixture error"});
 else res.end();
})).listen(Number(port),"127.0.0.1",()=>console.log("MCP_OAUTH_PROVIDER_READY SDK 1.25.1"));
