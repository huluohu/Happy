# Fixed slot codec draft, after actual maximum-field measurement
Input purephase5b3 + independent0686. Actual01 measurement at99322cf: legal RunEvidence2973bytes, FullFence2999bytes, duplicatedEvidence5989bytes. Includes128byteactor andservice each escapingto768bytes,253bytename,32byteref,48hexIDs,maximumcounters,39byteIPv6,UTCnanos,completeunknownintent. 2KiB doesNOTfit. No fields truncated. This establishesa counterexample and candidate bound; independentarithmetic review stillrequired.

Proposed fixedwidth4096bytes for BOTH distinctslotkinds:
Run slot: {"format":1,"kind":"run","record":RunEvidence|null,"padding":"ASCII spaces"}
Fence slot: {"format":1,"kind":"fence","record":FullFence|null,"padding":"ASCII spaces"}
The unknown/reservedfence contains fullRun once, notEvidence{run,fence}which woulddoubleit. A simultaneouslyretainedrun anditsfence occupyTWOslots and are countedtwice. Nullrecord is preallocatedinactive capacity, not unknownabsenceproof.

Onlycanonical encoderoutput accepted: exact4096bytes, closedkeys, requiredfields, format1, matchingkind, no duplicateescapedkeys/nullwhereinvalid/invalidUTF, paddingonlyliteralASCIIspace; decodevalidates then re-encodes and byte-compares. All phase/recovery outputs exactly4096 independentofrecordlength. Overflowerror nevertruncates. No dynamicwidthparameter or futureformatdowngrade.

Pure API candidate:
EncodeRunSlot(*RunEvidence) ([]byte,error)
DecodeRunSlot([]byte) (*RunEvidence,error)
EncodeFenceSlot(*FullFence) ([]byte,error)
DecodeFenceSlot([]byte) (*FullFence,error)
Runshapevalidated through existingEvidence validator with an in-memory matchingfence forprepared/unknown; this validatesrecordshapeonly, not existenceofits actualpairedslot. Fence validatesreserved/unknown andfullrunrelationship. Storeadapter later MUSTvalidatepairreferences/globalunique128table; thisAPI cannotdoit alone.

Actualpersistentembedding must use json.RawMessage or an equivalentlyvalidated rawJSONobject custommarshaler, NEVER[]byte(base64) orstring(doubleescaping). A rawslot root includesallits wrapperkeys/padding. Rootjson.Marshal maycanonicalcompactobjectwhitespace, so codec acceptsno objectwhitespaceoutside strings. Paddingis inside string and retained. Pureembeddingtestwill use actualencoding/json.RawMessage outerfields before/after replacingphase/recovery, andexactfixedbytes/countcommas. This is NOTactualdiskState/8MiBproof.

Budget: (256retainedrecent+2active)runSlots4096=1,056,768bytes;128fenceSlots4096=524,288bytes;subtotal1,581,056bytes plusarraydelimiters/commas/objectkeys. Everyreservedfenceslot countsagainst128 includingunknown; cannotallocate128unknownplus2reserveoutsidebudget. Entire8MiBlimit8,388,608 minusexisting16KiBreserve=8,372,224; subtotalaloneleaves6,791,168 forallothermainstate/autoheader/policies/receipts/summaries. Thoseothercodecwidthsnotyetmeasured; no guaranteedfitclaim and no borrowingexistingrecoveryreserve. Compareactualmarshal beforeadmission; fullstatecapacity maypause wellbefore nominalcounts.

Fixedslots don'tmakefsync/rename/ACKfailures disappear. Onlyproposedrepresentation-sizeinvariant, no diskI/O implemented, noauthorityminting. Sameactualmainfilewriter latermustcommitreservation+phase atomically; no new concurrentprivatewriter. Fullslotarraypreallocation andheadergrowth needfutureactualdiskStateproof. Slotsalone cannotpreventrollback/tampering/forgedhistory; validation is not authorization.

## Actual implemented interface and bounded qualification
Implementation2164b3c (thisdocumentationcommit doesnotchangesource). Exportconstants RunSlotBytes/FenceSlotBytes both4096, fourEncode/DecodeAPIsexactasabove. Full24root44nodepurepackagevalidation covers17phase/code maxima, maximumRun2973/fullFence2999; allpaddingcanonicalroundtrips exactly4096. ActualRawMessage {runs:[258],fences:[128]} json.Marshal measured1,581,463bytes (407bytesarray/objectoverhead) andempty→maximum→recovery replacementsnogrowth. Bothrootencoder andouteruseactualencoding/json, not sizeofestimates.

No actualdiskState MarshalJSON/clone/save validatedhere, no main8MiBguarantee. Actualslotarray/policyheader/migration muststillpreallocate/preservebytes throughrealwriter; newfield/formatgrowth failclosedandrequiresreview. Badrecord/overflow returnsErrInvalid, no truncation. Canonicalrepresentation is deterministic but not cryptographicstorageauthentication. Emptyrecord cannot beusedtoauthorizeclearingunknown; storetransitionvalidator mustforbidit. DecodeRunSlot locallysynthesizesmatchingfenceonlyforphase-shapedvalidation, not proofrealpairslotexists; futureglobalcrossreferencevalidatorrequired.

Integration boundary: futureprivateauto-domain storetypes should use json.RawMessage or matchingstrictcustommarshalertoembedrawobject; never []byte/string. Alladmissions needexactlatestrealmainstatecapacity plus atomicreservationSavebeforeI/O, no newconcurrentwriter. Fixedwidthdoesnotpreventdiskfull, permissions, fsync, rename or ACKloss; existingwriteBlocked/unknown safety cannotbeweakened.
