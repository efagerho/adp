// One 640-bit KMAC output under "ADP-traffic" || 0x01.
// Public projections select disjoint byte ranges with exclusive ends.
functions: traffic640/1, slice0_32/1, slice32_64/1, slice64_80/1
macros:
  a2b(m) = slice0_32(traffic640(m)),
  b2a(m) = slice32_64(traffic640(m)),
  sid(m) = slice64_80(traffic640(m))
