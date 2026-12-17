lemma pong_token_source [sources,reuse,heuristic={echo}]:
  "All s r t m n c #i. Sent(s,r,m,'pong',n,t,c)@i ==>
     (Ex #j. IssuedToken(t)@j & j < i) | (Ex #j. KU(t)@j & j < i)"

lemma cookie_binding:
  "All b app src cookie ck #i. UsedCookie(b,app,src,cookie,ck)@i ==>
     (Ex msg cte #j. Issued(b,app,src,cookie,ck,msg,cte)@j & j < i)
     | (Ex #j. CookieLeak(b,ck)@j & j < i)"

lemma kem_secret_source [reuse]:
  "All p s #h #i #u. Honest(p)@h & Encapsulated(p,s)@i & KU(s)@u ==>
     (Ex #x. StaticLeak(p)@x & x < u)"

lemma ephemeral_secrecy [reuse]:
  "All epk s #i #j. Ephemeral(epk)@i & Encapsulated(h(epk),s)@j ==>
      not (Ex #u. KU(s)@u)"

lemma reference_protection [heuristic={keys}]:
  "All a b app auth kr nr ka k #i #u. SentAuth(a,b,app,auth)@i
     & ReferenceKeys(auth,kr,nr,ka)@i & K(k)@u & (k = kr | k = nr | k = ka)
     ==> (Ex #j. StaticLeak(b)@j & j < u)"

lemma initiator_agreement [reuse,heuristic={keys}]:
  "All a b app auth m src ack #i. Accepted(a,b,app,auth,m,src,ack)@i ==>
     (Ex #j. Answered(a,b,app,auth,m,src,ack)@j & j < i)
     | (Ex #j. StaticLeak(b)@j & j < i)"

lemma responder_key_secrecy [reuse,heuristic={keys}]:
  "All a m #j #u. PendingKey(a,m)@j & KU(m)@u ==>
       j < u & (Ex #x. StaticLeak(a)@x & x < u)"

lemma responder_agreement [reuse,heuristic={keys}]:
  "All a b app auth m src ack kind #j #i.
     Answered(a,b,app,auth,m,src,ack)@j & Confirmed(m,kind)@i ==>
     (Ex #l. Accepted(a,b,app,auth,m,src,ack)@l & l < i)
     | (Ex #x. StaticLeak(a)@x & x < i)"

lemma challenge_transcript [reuse,heuristic={cookie}]:
  "All a b app auth m src ack msg cte cookie ck #i #j.
     SentAuth(a,b,app,auth)@i & SentFields(auth,msg,cte,cookie)@i
     & Answered(a,b,app,auth,m,src,ack)@j & UsedCookie(b,app,src,cookie,ck)@j ==>
     (Ex #h. Issued(b,app,src,cookie,ck,msg,cte)@h & h < i & h < j)
     | (Ex #x. CookieLeak(b,ck)@x & x < j)"

// A learned reference key would allow testing public identity candidates.
// Once the honest challenge matches, it also requires the exact epoch key.
lemma reference_forward_secrecy [heuristic={keys}]:
  "All a b app auth msg cte cookie ck src kr nr ka t #i #j #u.
     SentAuth(a,b,app,auth)@i & SentFields(auth,msg,cte,cookie)@i
     & ReferenceKeys(auth,kr,nr,ka)@i & Issued(b,app,src,cookie,ck,msg,cte)@j
     & K(t)@u & (t = kr | t = nr | t = ka) ==>
       (Ex #x. StaticLeak(b)@x & x < u)
       & (Ex #x. CookieLeak(b,ck)@x & x < u)"

lemma master_disclosure [reuse,heuristic={keys}]:
  "All a b app auth m src ack cookie ck #s #j #u.
     SentAuth(a,b,app,auth)@s & Answered(a,b,app,auth,m,src,ack)@j
     & UsedCookie(b,app,src,cookie,ck)@j & KU(m)@u ==>
       (Ex #x. StaticLeak(a)@x & x < u)
       & (Ex #y. StaticLeak(b)@y & y < u)
       & (Ex #z. CookieLeak(b,ck)@z & z < u)"

lemma traffic_secrecy [reuse,heuristic={keys}]:
  "All a b app auth m src ack cookie ck t #s #j #u.
     SentAuth(a,b,app,auth)@s & Answered(a,b,app,auth,m,src,ack)@j
     & UsedCookie(b,app,src,cookie,ck)@j & K(t)@u
     & (t = m | t = a2b(m) | t = b2a(m)) ==>
       (Ex #x. StaticLeak(a)@x & x < u)
       & (Ex #y. StaticLeak(b)@y & y < u)
       & (Ex #z. CookieLeak(b,ck)@z & z < u)"
