// Prefer the cookie's origin in the transcript proof, and the traffic
// and KEM key dependencies in the agreement and secrecy proofs.
tactic: cookie
presort: s
prio:
  regex "WaitChallenge|!Directory|!Epoch"
prio:
  regex "!KU\( (senc\(< *ke\(|~ck )"

tactic: keys
presort: s
prio:
  regex "WaitAck|WaitChallenge|!Directory|!Epoch|!Session"
prio:
  regex "!KU\( (kack|kref|nref|master|kb|a2b|b2a)\("
prio:
  regex "!KU\( ~p "
prio:
  regex "!KU\( senc\(<'v1'"
prio:
  regex "!KU\( (ke\(|~ck )"
deprio:
  regex "!KU\( ~token"

builtins: asymmetric-encryption, symmetric-encryption, hashing

// target16(app,b) models H("ADP-target" || 0x01 || App_ID || id_B)[0..16].
// It is public, so an observer can test guesses for the configured pair.
functions: target16/2, ref16/1, ke/3, kb/3, kref/1, nref/1, kack/1,
           master/3, sid/1, a2b/1, b2a/1, sack/1

// Fixed tags stand for the version and message type. All nonces and AAD
// are authenticated inside the symbolic AEAD. Factor repeated inputs
// out of T_A: base already commits to T_B, App_ID, id_B and AAD_R.
// AUTH is deterministic given base, AAD_R and id_A. The MAC arguments
// T_A and SID are fixed by the master term, so sack has a single input.
macros:
  init(app,b,n,epk) = <'init',target16(app,b),n,epk>,
  ticket(ck,nc,app,src,k,t) = <nc,senc(<k,t>,<'cookie',nc,app,src,ck>)>,
  aad(cookie,ctb) = <'auth',cookie,ctb>,
  reference(k,r,a) = senc(ref16(a),<kref(k),nref(k),r>),
  finalhash(pref,na,cta,obs,tok,a) = h(<'ack',pref,na,cta,obs,tok,a>),
  reply(k,pref,na,cta,obs,tok,m) =
     <'ack',pref,na,senc(<cta,obs,tok,sack(m)>,<'ack',pref,na,kack(k)>)>

// The authenticated vote-account directory is public. A registered
// validator may be compromised even before the first exchange.
rule New_identity:
  [ Fr(~sk) ]
  --[ Honest(h(pk(~sk))) ]->
  [ !Identity(~sk), !Directory(pk(~sk)), Out(pk(~sk)) ]

rule Reveal_static:
  [ !Identity(~sk) ]
  --[ StaticLeak(h(pk(~sk))) ]->
  [ Out(~sk) ]

rule New_epoch:
  [ !Identity(~b), Fr(~ck) ]
  -->
  [ !Epoch(~b,~ck) ]

rule Reveal_epoch:
  [ !Epoch(~b,~ck) ]
  --[ CookieLeak(h(pk(~b)),~ck) ]->
  [ Out(~ck) ]

rule Initiator_INIT:
  let b = h(bpk)
      msg = init($app,b,~n,pk(~e))
  in
  [ !Identity(~a), !Directory(bpk), In(<$app,$dst>), Fr(~n), Fr(~e) ]
  --[ Ephemeral(pk(~e)) ]->
  [ WaitChallenge(~a,bpk,$app,$dst,~n,~e), Out(msg) ]

// No responder state survives this rule.
rule Responder_CHALLENGE:
  let b = h(pk(~b))
      msg = init($app,b,n,epk)
      cte = aenc(~sse,epk)
      te = h(<msg,cte>)
      k = ke(~sse,te,b)
      cookie = ticket(~ck,<~pref,~tail>,$app,$src,k,te)
  in
  [ !Epoch(~b,~ck), In(msg), In(<$src,$dst>),
    Fr(~sse), Fr(~pref), Fr(~tail) ]
  --[ Issued(b,$app,$src,cookie,~ck,msg,cte), Encapsulated(h(epk),~sse) ]->
  [ Out(<$dst,'challenge',n,cookie,cte>) ]

rule Initiator_AUTH:
  let a = h(pk(~a))
      b = h(bpk)
      msg = init($app,b,~n,pk(~e))
      cookie = <<pref,tail>,box>
      cte = aenc(~sse,pk(~e))
      te = h(<msg,cte>)
      k = ke(~sse,te,b)
      ctb = aenc(~ssb,bpk)
      r = aad(cookie,ctb)
      tb = h(<te,$app,b,r>)
      base = kb(k,~ssb,tb)
      auth = <r,reference(base,r,a)>
  in
  [ WaitChallenge(~a,bpk,$app,$dst,~n,~e),
    In(<$dst,'challenge',~n,cookie,cte>), Fr(~ssb) ]
  --[ SentAuth(a,b,$app,auth), SentFields(auth,msg,cte,cookie),
      ReferenceKeys(auth,kref(base),nref(base),kack(base)), Encapsulated(b,~ssb) ]->
  [ WaitAck(~a,b,$app,$dst,pref,base,auth), Out(auth) ]

// The AUTH tag proves knowledge of the early secrets only. All registered
// public keys are candidates for the encrypted reference.
rule Responder_ACK:
  let a = h(apk)
      b = h(pk(~b))
      cookie = ticket(~ck,<pref,tail>,$app,$src,k,te)
      ctb = aenc(ssb,pk(~b))
      r = aad(cookie,ctb)
      tb = h(<te,$app,b,r>)
      base = kb(k,ssb,tb)
      auth = <r,reference(base,r,a)>
      cta = aenc(~ssa,apk)
      ta = finalhash(pref,~na,cta,$src,~token,a)
      m = master(base,~ssa,ta)
      ack = reply(base,pref,~na,cta,$src,~token,m)
  in
  [ !Epoch(~b,~ck), !Directory(apk), In(<$src,$dst>), In(auth),
    Fr(~ssa), Fr(~na), Fr(~token) ]
  --[ UsedCookie(b,$app,$src,cookie,~ck), FirstUse(b,cookie), IssuedToken(~token),
      Answered(a,b,$app,auth,m,$src,ack), Encapsulated(a,~ssa),
      PendingKey(a,m) ]->
  [ Pending(m,$src,~token), !Cache(b,$src,auth,m,ack), Out(<$dst,ack>) ]

// Model an atomic insert into the responder's consumed-cookie table.
// Replays can only use the byte-identical response already in the table.
restriction consume_cookie_once:
  "All b cookie #i #j. FirstUse(b,cookie)@i & FirstUse(b,cookie)@j ==> #i = #j"

// The network already has the original ACK and can replay it freely.
rule Responder_retry:
  [ !Cache(b,$src,auth,m,ack), In(<$src,auth>) ]
  --[ Retried(b,$src,auth,m,ack) ]->
  [ ]

rule Initiator_accept:
  let a = h(pk(~a))
      cta = aenc(~ssa,pk(~a))
      ta = finalhash(pref,na,cta,$obs,~token,a)
      m = master(base,~ssa,ta)
      ack = reply(base,pref,na,cta,$obs,~token,m)
  in
  [ WaitAck(~a,b,app,dst,pref,base,auth), In(<dst,ack>) ]
  --[ Accepted(a,b,app,auth,m,$obs,ack), Opened(m) ]->
  [ !Session('A','B',m,dst,a2b(m),b2a(m)), InitialReply(m,~token) ]
