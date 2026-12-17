builtins: asymmetric-encryption, symmetric-encryption, hashing
#include "traffic.inc"
functions: target16/2, ref16/1, initial704/1, slice32_56/1, slice56_88/1,
           early/3, client/5, server/1, master/3

// One 704-bit KMAC output under "ADP-initial" || 0x01.
macros:
  kr(sb) = slice0_32(initial704(sb)),
  nr(sb) = slice32_56(initial704(sb)),
  kc(sb) = slice56_88(initial704(sb))

// Constant packet tags include the version. The fixed zero padding is
// implicit in head. The public nonce nc is <Cookie_Prefix,tail>.
macros:
  head(app,b,n,ctb) = <'init',target16(app,b),n,ctb>,
  refbox(sb,hdr,a) = senc(ref16(a),<kr(sb),nr(sb),hdr>),
  init(hdr,sb,a) = <hdr,refbox(sb,hdr,a)>,
  earlykey(sa,sb,msg,cta,src,nc,app,a,b) = early(sa,sb,h(<msg,cta,src,nc,app,a,b>)),
  box(ck,nc,app,b,src,a,k) = senc(<ref16(a),k>,<'cookie',ck,nc,app,b,src>),
  ticket(ck,nc,app,b,src,a,k) = <nc,box(ck,nc,app,b,src,a,k)>,
  challenge(sb,msg,c,cta,src) = senc(<cta,src>,<kc(sb),'challenge',c,msg>),
  authHash(c,epk) = h(<'auth',c,epk>),
  finalkey(k,se,ha,cm,pref,cte) = master(k,se,h(<ha,cm,'ack',pref,cte>)),
  ack(m,pref,cte) = <'ack',pref,cte,server(m)>

// The cookie carries the challenge nonce. The complete INIT is local
// associated data. The master fixes the final hash and SID for server(m).
