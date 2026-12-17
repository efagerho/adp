builtins: asymmetric-encryption, symmetric-encryption, hashing
#include "traffic.inc"
functions: target16/2, ref16/1, reference448/1, slice32_56/1, kc/2,
           early/3, client/6, server/1, master/3

// One 448-bit KMAC output under "ADP-reference" || 0x01.
macros:
  kr(sb) = slice0_32(reference448(sb)),
  nr(sb) = slice32_56(reference448(sb))

// Constant packet tags include the version. The fixed zero padding is
// implicit in head. The public nonce nc is <Cookie_Prefix,tail>.
macros:
  head(app,b,n,ctb) = <'init',target16(app,b),n,ctb>,
  refbox(sb,hdr,a) = senc(ref16(a),<kr(sb),nr(sb),hdr>),
  init(hdr,sb,a) = <hdr,refbox(sb,hdr,a)>,
  earlykey(sa,sb,msg,cta,src,nc,app,a,b) = early(sa,sb,h(<msg,cta,src,nc,app,a,b>)),
  box(ck,nc,app,b,src,a,k) = senc(<ref16(a),k>,<'cookie',ck,nc,app,b,src>),
  ticket(ck,nc,app,b,src,a,k) = <nc,box(ck,nc,app,b,src,a,k)>,
  challenge(sb,msg,c,cta,src) = senc(<cta,src>,<'challenge',kc(sb,h(msg)),c>),
  auth(k,c,epk,app,a,b) = <'auth',c,epk,client(k,c,epk,app,a,b)>,
  finalkey(k,se,c,epk,app,a,b,t) = master(k,se,h(<c,epk,app,a,b,t>)),
  ack(m,pref,cte,t) = <'ack',pref,cte,t,server(m)>

// Factor repeated terms out of finalkey. Given k, the cookie, epk,
// app and identities fix the entire AUTH including the MAC. The cookie
// fixes the ACK prefix, and se and epk fix the encapsulation. The token
// completes the ACK header. The master fixes the final hash and SID.
