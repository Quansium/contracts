# Vectors

`prepare.py` downloads the signature verification vectors of the [NIST ACVP server](https://github.com/usnistgov/ACVP-Server) at a pinned commit, checks their SHA-256 and writes them in the input layout of the benchmarks. Downloaded and generated files are not stored in the repository.

Measurement samples are produced by `benchmarks/stylus/generate`. They contain 20 signatures over 32 byte messages for each parameter set, made with keys derived from a fixed seed. These keys must not be used for any other purpose.
