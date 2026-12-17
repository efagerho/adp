// First DATA can be any genuine application record, including one sent
// after a lost fifth flight. Consume the same pending fact on either path.
rule Send_token_confirmation:
  let c = seal(m,'pong',~n,token,a2b(m))
  in
  [ InitialReply(m,token), Fr(~n) ]
  --[ InitialPong(m), Sent('A','B',m,'pong',~n,token,c), Sealed(a2b(m),~n) ]->
  [ Out(<'v1','pong',sid(m),~n,c>) ]

rule Confirm_DATA:
  let c = seal(m,'data',n,p,a2b(m))
  in
  [ Pending(m,src,token), In(<src,'v1','data',sid(m),n,c>) ]
  --[ Confirmed(m,'data'), Received('A','B',m,'data',n,p,c,a2b(m)) ]->
  [ !Session('B','A',m,src,b2a(m),a2b(m)) ]

rule Confirm_PONG:
  let c = seal(m,'pong',n,token,a2b(m))
  in
  [ Pending(m,src,token), In(<src,'v1','pong',sid(m),n,c>) ]
  --[ Confirmed(m,'pong'), Received('A','B',m,'pong',n,token,c,a2b(m)) ]->
  [ !Session('B','A',m,src,b2a(m),a2b(m)) ]
