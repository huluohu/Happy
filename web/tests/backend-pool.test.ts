import test from "node:test";
import assert from "node:assert/strict";
import {serviceDraft,servicePayload,replaceServiceDraft} from "../src/service-payload.ts";

function source(){return {...serviceDraft(),kind:"http" as const,backendPool:{mode:"priority" as const,healthPath:"/health",intervalSeconds:2,timeoutMillis:100,targets:[{target:"backup.test:19091",backendDNS:{resolver:"127.0.0.1:19053",addresses:["127.0.0.1"],cnameChain:["alias.test"]}}]}};}
test("pool editor is detached and cross-service replacement removes every secondary",()=>{
 const s=source();const draft=serviceDraft(s) as ReturnType<typeof source>;
 draft.backendPool.targets[0]!.backendDNS!.addresses.push("127.0.0.2");draft.backendPool.targets[0]!.target="changed.test:19091";
 assert.equal(s.backendPool.targets[0]!.target,"backup.test:19091");assert.deepEqual(s.backendPool.targets[0]!.backendDNS!.addresses,["127.0.0.1"]);
 replaceServiceDraft(draft,serviceDraft());assert.equal(draft.backendPool,undefined);
});
test("pool payload never sends observed pins/aliases or hidden protocol policy",()=>{
 const draft=source();const payload=servicePayload(draft) as ReturnType<typeof source>;
 assert.deepEqual(payload.backendPool.targets[0]!.backendDNS!.addresses,[]);assert.equal(payload.backendPool.targets[0]!.backendDNS!.cnameChain,undefined);
 assert.deepEqual(draft.backendPool.targets[0]!.backendDNS!.addresses,["127.0.0.1"]);
 assert.equal((servicePayload({...draft,kind:"tcp"}) as ReturnType<typeof source>).backendPool,undefined);
 assert.equal((servicePayload({...draft,httpAction:"redirect"}) as ReturnType<typeof source>).backendPool,undefined);
});
