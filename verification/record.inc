// The version, type and SID are public AAD. Authenticate them and the
// public nonce inside the ideal encryption. Role names never go on the wire.
macros: seal(m,kind,n,p,k) = senc(<'v1',kind,sid(m),n,p>,k)
