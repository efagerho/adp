#include "wire.inc"
builtins: multiset
functions: entry/1

tactic: keys
presort: s
prio:
  regex "WaitChallenge|WaitAck|!Epoch|!Identity|!Directory"
prio:
  regex "IssuedToken|!KU\( ~(sa|sb|se|ck|sk|b|a|p)( |\.)"
prio:
  regex "!KU\( (master|traffic640|reference448|slice0_32|slice32_64|slice32_56|client|server|early|kc)\("
prio:
  regex "WaitAck|WaitChallenge|!Directory|!Epoch|!Session|InitialReply|Pending"
prio:
  regex "∥"
prio:
  regex "!KU\( senc\(<'v1'"
deprio:
  regex "!KU\( slice64_80\(|!KU\( ~token"

// Resolve the cookie before exploring the authentication proof.
tactic: cookie
presort: s
prio:
  regex "!Epoch|!Identity|!Directory"
prio:
  regex "!KU\( ~ck|!KU\( senc\(<ref16"
prio:
  regex "!Directory|!Epoch|∥"
deprio:
  regex "!KU\( client"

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
  let a = h(pk(~a))
      b = h(bpk)
      hdr = head($app,b,~n,aenc(~sb,bpk))
      msg = init(hdr,~sb,a)
  in
  [ !Identity(~a), !Directory(bpk), In(<$app,$dst>), Fr(~n), Fr(~sb) ]
  --[ Started(a,b,$app,msg), Encapsulated(b,~sb),
      ReferenceKeys(msg,kr(~sb),nr(~sb)), Sealed(kr(~sb),nr(~sb)) ]->
  [ WaitChallenge(~a,bpk,$app,$dst,msg,~sb), Out(msg) ]

// No per-request output facts other than the datagram itself.
rule Responder_CHALLENGE:
  let a = h(apk)
      b = h(pk(~b))
      msg = init(head($app,b,n,aenc(sb,pk(~b))),sb,a)
      nc = <~pref,~tail>
      cta = aenc(~sa,apk)
      k = earlykey(~sa,sb,msg,cta,$src,nc,$app,a,b)
      c = ticket(~ck,nc,$app,b,$src,a,k)
      reply = challenge(sb,msg,c,cta,$src)
  in
  [ !Epoch(~b,~ck), !Directory(apk), In(<$src,$dst>), In(msg),
    Fr(~sa), Fr(~pref), Fr(~tail) ]
  --[ Issued(a,b,$app,$src,c,k,~ck), Challenged(msg,c), Encapsulated(a,~sa),
      Sealed(~ck,nc), Sealed(kc(sb,h(msg)),nc) ]->
  [ Out(<$dst,'challenge',c,reply>) ]

// A fresh ML-KEM-512 key is authenticated by the two static KEMs.
// The network already knows the returned cookie.
rule Initiator_AUTH:
  let a = h(pk(~a))
      b = h(bpk)
      nc = <pref,tail>
      c = <nc,body>
      cta = aenc(~sa,pk(~a))
      reply = challenge(~sb,msg,c,cta,$obs)
      k = earlykey(~sa,~sb,msg,cta,$obs,nc,app,a,b)
  in
  [ WaitChallenge(~a,bpk,app,dst,msg,~sb), In(<dst,'challenge',c,reply>), Fr(~e) ]
  --[ SentAuth(a,b,app,$obs,c,k,pk(~e)), AnsweredChallenge(msg,c), Ephemeral(pk(~e)) ]->
  [ WaitAck(a,b,app,dst,$obs,c,k,~e), Out(<pk(~e),client(k,c,pk(~e),app,a,b)>) ]

// B opens the cookie and checks the client MAC in the only
// transition that allocates state. A retry reuses this encapsulation.
rule Responder_ACK:
  let a = h(apk)
      b = h(pk(~b))
      c = ticket(~ck,<pref,tail>,$app,b,$src,a,k)
      request = auth(k,c,epk,$app,a,b)
      cte = aenc(~se,epk)
      m = finalkey(k,~se,c,epk,$app,a,b,~token)
      reply = ack(m,pref,cte,~token)
  in
  [ !Epoch(~b,~ck), !Directory(apk), Spent(~ck,seen)[-],
    In(<$src,$dst>), In(request), Fr(~se), Fr(~token) ]
  --[ Admitted(a,b,$app,$src,c,k,epk,m), UsedCookie(b,$app,$src,c,~ck),
      Insert(~ck,entry(c),seen), Allocated(m), IssuedToken(~token),
      EphemeralEncap(epk,~se,m), Answered(b,$src,request,m,reply) ]->
  [ Spent(~ck,seen ++ entry(c)), !Cache(b,$src,request,m,reply),
    Pending(m,$src,~token), Retry('B','A',m,~token,b2a(m)), Out(<$dst,reply>) ]

restriction cache_miss:
  "All ck x rest #i. Insert(ck,x,rest ++ x)@i ==> F"

rule Responder_retry:
  [ !Cache(b,$src,request,m,reply), In(<$src,request>) ]
  --[ Retried(b,$src,request,m,reply) ]->
  [ ]

rule Initiator_accept:
  let c = <<pref,tail>,body>
      cte = aenc(~se,pk(~e))
      m = finalkey(k,~se,c,pk(~e),app,a,b,t)
  in
  [ WaitAck(a,b,app,dst,obs,c,k,~e), In(<dst,ack(m,pref,cte,t)>) ]
  --[ Accepted(a,b,app,obs,c,k,pk(~e),m), Opened(m), TokenReceived(t) ]->
  [ !Session('A','B',m,dst,a2b(m),b2a(m)), InitialReply(m,t) ]
