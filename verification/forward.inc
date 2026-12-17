// The ephemeral decapsulation key is private to the initiator. Even
// disclosure of both static keys and every cookie key leaves se hidden.
lemma ephemeral_secrecy [reuse, heuristic={keys}]:
  "All epk se m #i #j. Ephemeral(epk)@i & EphemeralEncap(epk,se,m)@j ==>
      not (Ex #u. KU(se)@u)"

lemma master_source [reuse, heuristic={keys}]:
  "All k se tf #u. KU(master(k,se,tf))@u ==>
     (Ex #x. KU(k)@x & x < u) & (Ex #y. KU(se)@y & y < u)"

lemma matching_master_secrecy [reuse, heuristic={keys}]:
  "All epk se m #i #j. Ephemeral(epk)@i & EphemeralEncap(epk,se,m)@j ==>
     not (Ex #u. KU(m)@u)"

lemma authenticated_master_secrecy [reuse, hide_lemma=master_source]:
  "All a b app src c k epk m #s #j.
     SentAuth(a,b,app,src,c,k,epk)@s & Admitted(a,b,app,src,c,k,epk,m)@j ==>
     not (Ex #u. KU(m)@u)"

// Reduce key disclosure to master disclosure before expanding the transcript.
lemma traffic_material_source [reuse, heuristic={keys}]:
  "All m #u. KU(traffic768(m))@u ==> (Ex #x. KU(m)@x & x < u)"

lemma a2b_key_source [reuse, heuristic={keys}]:
  "All m #u. KU(a2b(m))@u ==> (Ex #x. KU(m)@x & x < u)"

lemma b2a_key_source [reuse, heuristic={keys}]:
  "All m #u. KU(b2a(m))@u ==> (Ex #x. KU(m)@x & x < u)"

// Resolve echoes within their own session before expanding the handshake.
tactic: tokens
presort: s
prio:
  regex "~~>|IssuedToken|∥|Sent\(|Retry\("
prio:
  regex "!KU\( (slice0_32|slice32_64|traffic768)\("
deprio:
  regex "!KU\( slice64_80\("

lemma initial_token_source [reuse, heuristic={tokens}, hide_lemma=master_source]:
  "All m #u. KU(initialToken(m))@u ==> (Ex #x. KU(m)@x & x < u)"

lemma traffic_secrecy [hide_lemma=master_source]:
  "All a b app src c k epk m #s #j.
     SentAuth(a,b,app,src,c,k,epk)@s & Admitted(a,b,app,src,c,k,epk,m)@j ==>
     not (Ex t #u. K(t)@u & (t = m | t = traffic768(m) | t = a2b(m) | t = b2a(m)
                               | t = initialToken(m)))"
