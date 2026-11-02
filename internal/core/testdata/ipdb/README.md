# Synthetic XDB interoperability fixtures

All source rows in v4.txt/v6.txt are authored for Happy testing and dedicated to CC0-1.0. Labels state Synthetic; no labels represent actual locations. No real upstream geolocation data is included. Generated binary layout belongs to the public ip2region XDB format, not an invented Happy format.

Official maker module: github.com/lionsoul2014/ip2region/maker/golang v0.0.0-20261028042204-6a276cc7c4f9; checksum h1:Vg+vJeLDvO8n2viUZMOnox7VTE2X8UqH2cjJxA36i+M=.

Generate with the official maker from its module directory using the isolated Go SDK: `go run . gen --src=ABSOLUTE/v4.txt --dst=ABSOLUTE/v4.xdb --version=ipv4 --log-level=error`, and the corresponding v6 files/ipv6 flag. The maker's header creation timestamp is variable; fixtures are committed with exact checksums below, rather than claiming byte-reproducible maker output. Binding and maker were resolved through the Go module proxy/checksum mechanism. No system toolchain changes.

- v4.txt: 143 bytes, SHA-256 `963a6b6ac583e074a850bb7c21848b543c3d1e6e01f0d200a236c3be52e61bec`
- v6.txt: 218 bytes, SHA-256 `0b921f37f946ef4091f9762fb8747fe71e549062425267ba3117ca325c115afb`
- v4.xdb: 1442126 bytes, SHA-256 `b8b47ff34eb1275d1cd12d53f2dad4d00c06fc1371292604b42300dfe917efc0`
- v6.xdb: 3015038 bytes, SHA-256 `4d4d9e3e9aa6e51b2dcb043faad2df58a4b3701b1f25c6b45b31e5988d806bc9`
