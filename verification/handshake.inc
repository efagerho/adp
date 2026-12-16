builtins: asymmetric-encryption, symmetric-encryption, hashing

// Each free function denotes one distinct fixed KMAC label or truncation.
functions: k1/6, master/7, a2b/1, b2a/1, authkey/1, sid/1,
           cauth/3, sack/4, hint14/1

rule New_identity:
  [ Fr(~sk) ]
  --[ Honest(h(pk(~sk))) ]->
  [ !Identity(~sk), Out(pk(~sk)) ]

rule Reveal_static:
  [ !Identity(~sk) ]
  --[ StaticLeak(h(pk(~sk))) ]->
  [ Out(~sk) ]

// Each epoch has independent coins. Keeping old epochs usable overapproximates
// the two-key acceptance window for the agreement and secrecy properties.
rule New_epoch:
  [ !Identity(~b), Fr(~ck) ]
  -->
  [ !Epoch(~b,~ck) ]

rule Reveal_epoch:
  [ !Epoch(~b,~ck) ]
  --[ CookieLeak(h(pk(~b)),~ck) ]->
  [ Out(~ck) ]

rule Initiator_INIT:
  [ !Identity(~a), In(<bpk,$app,$dst>), Fr(~n) ]
  -->
  [ WaitChallenge(~a,bpk,$app,$dst,~n),
    Out(<'init',$app,hint14(h(bpk)),~n,pk(~a)>) ]

rule Responder_CHALLENGE:
  let a = h(apk)
      b = h(pk(~b))
      cta = aenc(~ssa,apk)
      k = k1(~ssa,$app,a,b,n,cta)
      nc = <~pref,~tail>
      cookie = <nc,senc(<'cookie',nc,$app,$src,a,k>,~ck)>
  in
  [ !Epoch(~b,~ck), In(<'init',$app,hint14(b),n,apk>), In(<$src,$dst>),
    Fr(~ssa), Fr(~pref), Fr(~tail) ]
  --[ IssuedFields(a,b,$app,$src,n,cookie,cta), Encapsulated(a,~ssa) ]->
  [ Out(<$dst,'challenge',n,cookie,cta>) ]

rule Initiator_AUTH:
  let a = h(pk(~a))
      b = h(bpk)
      cookie = <<pref,tail>,box>
      k = k1(adec(cta,~a),$app,a,b,~n,cta)
      ctb = aenc(~ssb,bpk)
      m = master(k,~ssb,cookie,$app,a,b,ctb)
  in
  [ WaitChallenge(~a,bpk,$app,$dst,~n),
    In(<$dst,'challenge',~n,cookie,cta>), Fr(~ssb) ]
  --[ SentAuth(a,b,$app,m), SentFields(a,b,$app,m,~n,cookie,cta,ctb),
      Encapsulated(b,~ssb) ]->
  [ WaitAck(a,b,$app,$dst,pref,m),
    Out(<'auth',cookie,ctb,cauth(authkey(m),cookie,ctb)>) ]

// Session(local role, peer role, master, verified peer address, tx, rx).
// B may send immediately. A must first authenticate the ACK.
rule Responder_ACK:
  let b = h(pk(~b))
      nc = <pref,tail>
      cookie = <nc,senc(<'cookie',nc,$app,$src,a,k>,~ck)>
      m = master(k,adec(ctb,~b),cookie,$app,a,b,ctb)
  in
  [ !Epoch(~b,~ck), In(<$src,$dst>),
    In(<'auth',cookie,ctb,cauth(authkey(m),cookie,ctb)>) ]
  --[ CheckedAuth(a,b,$app,m,$src), UsedCookie(b,$app,$src,cookie,~ck),
      Answered(b,cookie,ctb,m) ]->
  [ Out(<$dst,'ack',pref,$src,sack(authkey(m),pref,$src,sid(m))>),
    Out(sid(m)), !Session('B','A',m,$src,b2a(m),a2b(m)) ]

rule Initiator_accept:
  [ WaitAck(a,b,$app,$dst,pref,m),
    In(<$dst,'ack',pref,$obs,sack(authkey(m),pref,$obs,sid(m))>) ]
  --[ Accepted(a,b,$app,m,$obs) ]->
  [ Out(sid(m)), !Session('A','B',m,$dst,a2b(m),b2a(m)) ]

lemma cookie_binding [reuse]:
  "All b app addr cookie ck #i. UsedCookie(b,app,addr,cookie,ck)@i ==>
     (Ex a n cta #j. IssuedFields(a,b,app,addr,n,cookie,cta)@j & j < i)
     | (Ex #j. CookieLeak(b,ck)@j & j < i)"

lemma kem_secret_source [reuse]:
  "All p s #h #i #u. Honest(p)@h & Encapsulated(p,s)@i & K(s)@u ==>
     (Ex #x. StaticLeak(p)@x & x < u)"

// An honest exchange may complete at B even if the ACK is lost.
lemma traffic_secrecy [reuse]:
  "All a b app m addr cookie ck t #i #j #u.
     SentAuth(a,b,app,m)@i & CheckedAuth(a,b,app,m,addr)@j
     & UsedCookie(b,app,addr,cookie,ck)@j
     & K(t)@u & (t = a2b(m) | t = b2a(m)) ==>
     (Ex #y. StaticLeak(b)@y & y < u)
     & ((Ex #x. StaticLeak(a)@x & x < u) | (Ex #x. CookieLeak(b,ck)@x & x < u))"
