#include "record.inc"

// A fresh payload tests confidentiality. The adversary can also choose
// known application messages, including repeats.
rule Send_private:
  let c = seal(m,'data',~n,~p,tx)
  in
  [ !Session(local,peer,m,addr,tx,rx), Fr(~n), Fr(~p) ]
  --[ Sent(local,peer,m,'data',~n,~p,c), PrivateData(m,tx,~p), Sealed(tx,~n) ]->
  [ Out(<'v1','data',sid(m),~n,c>) ]

rule Send_known:
  let c = seal(m,'data',~n,p,tx)
  in
  [ !Session(local,peer,m,addr,tx,rx), Fr(~n), In(p) ]
  --[ Sent(local,peer,m,'data',~n,p,c), Sealed(tx,~n) ]->
  [ Out(<'v1','data',sid(m),~n,c>) ]

rule Receive_data:
  let c = seal(m,'data',n,p,rx)
  in
  [ !Session(local,peer,m,addr,tx,rx), In(<addr,'v1','data',sid(m),n,c>) ]
  --[ Received(peer,local,m,'data',n,p,c,rx) ]->
  [ ]

// Retransmitting a stored packet performs no new encryption.
lemma aead_nonce_unique:
  "All k n #i #j. Sealed(k,n)@i & Sealed(k,n)@j ==> #i = #j"

// The same sealed body must retain its session, direction and header,
// even when the network replaces every cleartext field.
lemma cross_session_isolation:
  "All s r m kind n p c s2 r2 m2 kind2 n2 p2 k #i #j.
     Sent(s,r,m,kind,n,p,c)@i & Received(s2,r2,m2,kind2,n2,p2,c,k)@j
     ==> m = m2 & kind = kind2 & n = n2 & p = p2"

lemma no_reflection:
  "All s r m kind n p c s2 r2 m2 kind2 n2 p2 k #i #j.
     Sent(s,r,m,kind,n,p,c)@i & Received(s2,r2,m2,kind2,n2,p2,c,k)@j
     ==> s = s2 & r = r2 & not (s = r)"
