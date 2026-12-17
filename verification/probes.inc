// One retry per initial or regular probe, with the original token and a fresh nonce.
// Conservatively allow late retries.
rule Retry_ping:
  let c = seal(m,'ping',~n,token,tx)
  in
  [ Retry(local,peer,m,token,tx), Fr(~n) ]
  --[ Sent(local,peer,m,'ping',~n,token,c), RetriedProbe(m,token), Sealed(tx,~n) ]->
  [ Out(<'v1','ping',sid(m),~n,c>) ]

// Abstract from timer scheduling. An outstanding probe can be confirmed
// once, and only by an authenticated PONG for its own session and token.
rule Send_ping:
  let c = seal(m,'ping',~n,~token,tx)
  in
  [ !Session(local,peer,m,addr,tx,rx), Fr(~n), Fr(~token) ]
  --[ Sent(local,peer,m,'ping',~n,~token,c), IssuedToken(m,~token), Sealed(tx,~n) ]->
  [ Out(<'v1','ping',sid(m),~n,c>), Probe(local,m,~token),
    Retry(local,peer,m,~token,tx) ]

rule Receive_ping:
  let c = seal(m,'ping',n,token,rx)
      reply = seal(m,'pong',~nr,token,tx)
  in
  [ !Session(local,peer,m,addr,tx,rx), Fr(~nr),
    In(<addr,'v1','ping',sid(m),n,c>) ]
  --[ Received(peer,local,m,'ping',n,token,c,rx),
      Sent(local,peer,m,'pong',~nr,token,reply), Sealed(tx,~nr) ]->
  [ Out(<'v1','pong',sid(m),~nr,reply>) ]

rule Receive_pong:
  let c = seal(m,'pong',n,token,rx)
  in
  [ !Session(local,peer,m,addr,tx,rx), Probe(local,m,token),
    In(<addr,'v1','pong',sid(m),n,c>) ]
  --[ Received(peer,local,m,'pong',n,token,c,rx) ]->
  [ ]

lemma probe_once:
  "All peer local m n token c k n2 c2 k2 #i #j.
     Received(peer,local,m,'pong',n,token,c,k)@i
     & Received(peer,local,m,'pong',n2,token,c2,k2)@j ==> #i = #j"
