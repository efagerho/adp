// Prefer the cookie's origin in the transcript proof, and the traffic
// and KEM key dependencies in the agreement and secrecy proofs.
tactic: cookie
presort: s
prio:
  regex "WaitChallenge|!Directory|!Epoch"
prio:
  regex "!KU\( (senc\(< *ke\(|~ck )"

// Follow the incoming ciphertext before expanding unrelated session facts.
tactic: echo
presort: s
prio:
  regex "last|∥|IssuedToken"
prio:
  regex "!KU\( senc\(<'v1', 'ping'|Retry\("
prio:
  regex "InitialReply|WaitAck|!KU\( senc\(<aenc\("
deprio:
  regex "!Session|!KU\( sid\("

tactic: keys
presort: s
prio:
  regex "IssuedToken"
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

#include "wire.inc"
builtins: multiset
functions: entry/1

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
  [ !Epoch(~b,~ck), Spent(~ck,'empty') ]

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
  --[ Issued(b,$app,$src,cookie,~ck,msg,cte), Encapsulated(h(epk),~sse),
      Sealed(~ck,<~pref,~tail>) ]->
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
      ReferenceKeys(auth,kref(base),nref(base),kack(base)), Encapsulated(b,~ssb),
      Sealed(kref(base),nref(base)) ]->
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
  [ !Epoch(~b,~ck), Spent(~ck,seen)[-], !Directory(apk), In(<$src,$dst>), In(auth),
    Fr(~ssa), Fr(~na), Fr(~token) ]
  --[ UsedCookie(b,$app,$src,cookie,~ck), Insert(~ck,entry(cookie),seen), IssuedToken(~token),
      Answered(a,b,$app,auth,m,$src,ack), Encapsulated(a,~ssa),
      PendingKey(a,m), Sealed(kack(base),~na) ]->
  [ Spent(~ck,seen ++ entry(cookie)), !Cache(b,$src,auth,m,ack),
    Pending(m,$src,~token), Retry('B','A',m,~token,b2a(m)), Out(<$dst,ack>) ]

// A lookup tests only the current contents of this epoch's table.
// The initial marker keeps the AC multiset nonempty.
restriction cache_miss:
  "All ck x rest #i. Insert(ck,x,rest ++ x)@i ==> F"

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
