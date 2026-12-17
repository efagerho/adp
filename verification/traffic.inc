// One 768-bit KMAC output under "ADP-traffic" || 0x01.
// Public projections select disjoint byte ranges with exclusive ends.
functions: traffic768/1, slice0_32/1, slice32_64/1, slice64_80/1, slice80_96/1
macros:
  a2b(m) = slice0_32(traffic768(m)),
  b2a(m) = slice32_64(traffic768(m)),
  sid(m) = slice64_80(traffic768(m)),
  initialToken(m) = slice80_96(traffic768(m))
