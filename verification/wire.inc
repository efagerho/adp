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
  cookie_box(ck,nc,app,src,k,t) = senc(<k,t>,<'cookie',nc,app,src,ck>),
  ticket(ck,nc,app,src,k,t) = <nc,cookie_box(ck,nc,app,src,k,t)>,
  aad(cookie,ctb) = <'auth',cookie,ctb>,
  reference(k,r,a) = senc(ref16(a),<kref(k),nref(k),r>),
  finalhash(pref,na,cta,obs,tok,a) = h(<'ack',pref,na,cta,obs,tok,a>),
  ack_box(k,pref,na,cta,obs,tok,m) = senc(<cta,obs,tok,sack(m)>,<'ack',pref,na,kack(k)>),
  reply(k,pref,na,cta,obs,tok,m) = <'ack',pref,na,ack_box(k,pref,na,cta,obs,tok,m)>
