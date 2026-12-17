lemma kem_secret_source [reuse, heuristic={keys}]:
  "All p s #h #i #u. Honest(p)@h & Encapsulated(p,s)@i & KU(s)@u ==>
     (Ex #x. StaticLeak(p)@x & x < u)"

lemma reference_protection [heuristic={keys}]:
  "All a b app msg kr nr k #i #u. Started(a,b,app,msg)@i
     & ReferenceKeys(msg,kr,nr)@i & K(k)@u & (k = kr | k = nr)
     ==> (Ex #j. StaticLeak(b)@j & j < u)"

lemma cookie_binding [reuse, heuristic={cookie}]:
  "All a b app src c k epk m ck #i. Admitted(a,b,app,src,c,k,epk,m)@i
     & UsedCookie(b,app,src,c,ck)@i ==>
     (Ex #j. Issued(a,b,app,src,c,k,ck)@j & j < i)
     | ((Ex #x. CookieLeak(b,ck)@x & x < i)
        & (Ex #y. GuardLeak(b)@y & y < i))"

lemma challenge_transcript [reuse, heuristic={keys}]:
  "All a b app src c k epk msg #i. SentAuth(a,b,app,src,c,k,epk)@i & AnsweredChallenge(msg,c)@i ==>
    (Ex ck #j. Issued(a,b,app,src,c,k,ck)@j & Challenged(msg,c)@j & j < i)
    | (Ex #x. StaticLeak(b)@x & x < i)"

lemma early_secret_source [reuse, heuristic={keys}]:
  "All a b app src c k ck #i #u. Issued(a,b,app,src,c,k,ck)@i & KU(k)@u ==>
    (Ex #x. StaticLeak(a)@x & x < u)
    | ((Ex #x. CookieLeak(b,ck)@x & x < u) & (Ex #y. GuardLeak(b)@y & y < u))"

// Admission itself requires an authentic prior client proof.
lemma responder_agreement [reuse, heuristic={keys}, hide_lemma=challenge_transcript]:
  "All a b app src c k epk m ck #i. Admitted(a,b,app,src,c,k,epk,m)@i
     & UsedCookie(b,app,src,c,ck)@i ==>
     (Ex #j. SentAuth(a,b,app,src,c,k,epk)@j & j < i)
     | (Ex #x. StaticLeak(a)@x & x < i)
     | ((Ex #x. CookieLeak(b,ck)@x & x < i) & (Ex #y. GuardLeak(b)@y & y < i))"

// If B's static key leaks after k, a forged challenge can carry a
// different cookie. Identify the source of the leak by k itself.
lemma initiator_early_secret [
    reuse,
    heuristic={keys},
    hide_lemma=responder_agreement,
    hide_lemma=early_secret_source]:
  "All a b app src c k epk #i #u. SentAuth(a,b,app,src,c,k,epk)@i & KU(k)@u ==>
     (Ex #x. StaticLeak(b)@x & x < u)
     | (Ex original ck #h #x #y. Issued(a,b,app,src,original,k,ck)@h
         & CookieLeak(b,ck)@x & GuardLeak(b)@y & x < u & y < u)"

lemma initiator_agreement [
    reuse,
    heuristic={keys},
    hide_lemma=responder_agreement,
    hide_lemma=early_secret_source]:
  "All a b app src c k epk m #i. Accepted(a,b,app,src,c,k,epk,m)@i ==>
     (Ex #j. Admitted(a,b,app,src,c,k,epk,m)@j & j < i)
     | (Ex #x. StaticLeak(b)@x & x < i)
     | (Ex ck #h #x #y. Issued(a,b,app,src,c,k,ck)@h
         & CookieLeak(b,ck)@x & GuardLeak(b)@y & x < i & y < i)"
