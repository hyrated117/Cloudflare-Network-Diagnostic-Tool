# MCP SDK tarballs for the integration test

`Tools/test_mcp_sdk.py` installs the official `@modelcontextprotocol/client` SDK and its
transitive packages from these files with `npm install --offline` and an empty npm cache.
No required check asks the npm registry for a package. It runs the SDK against both MCP
servers in the legacy and modern protocol eras.

The files are the official npm pack tarballs for the pinned versions, copied unchanged.
The direct dependency and every transitive package are listed, so an install cannot pick
a different version from a range.

| file | package | version |
| --- | --- | --- |
| `modelcontextprotocol-client-2.6.0.tgz` | `@modelcontextprotocol/client` | 2.6.0 |
| `modelcontextprotocol-core-2.6.0.tgz` | `@modelcontextprotocol/core` | 2.6.0 |
| `opentelemetry-api-1.9.1.tgz` | `@opentelemetry/api` | 1.9.1 |
| `cross-spawn-7.1.2.tgz` | `cross-spawn` | 7.1.2 |
| `eventsource-3.0.7.tgz` | `eventsource` | 3.0.7 |
| `eventsource-parser-3.1.1.tgz` | `eventsource-parser` | 3.1.1 |
| `isexe-2.0.0.tgz` | `isexe` | 2.0.0 |
| `jose-6.3.1.tgz` | `jose` | 6.3.1 |
| `path-key-3.1.1.tgz` | `path-key` | 3.1.1 |
| `pkce-challenge-5.0.2.tgz` | `pkce-challenge` | 5.0.2 |
| `shebang-command-2.0.0.tgz` | `shebang-command` | 2.0.0 |
| `shebang-regex-3.0.0.tgz` | `shebang-regex` | 3.0.0 |
| `which-2.0.2.tgz` | `which` | 2.0.2 |
| `zod-4.6.7.tgz` | `zod` | 4.6.7 |

The test checks each tarball's package name and version against the table, and checks
its SHA256 against the digests below. A swapped tarball or stale entry fails the check:

```
0410553aef3843250cad63603c4d808217ac1ed9f16381879b8617696f64c101  cross-spawn-7.1.2.tgz
7c62d4bb196e59b39c5af79e550d6fe4261649a74d9f5e605b071e1da6081c92  eventsource-3.0.7.tgz
44a0a0ca6cecea76ac47de3e73414ceb32dbbfb8f3b6408906d81170c68e36ed  eventsource-parser-3.1.1.tgz
47cfe872e088e28c53b736fef305324b57cc1cfc9f72a9b0f769f92731cb8359  isexe-2.0.0.tgz
02f2a6868ce73e86add2805a1dc0d2e427499ae7fdb9578fe57d723c1842effb  jose-6.3.1.tgz
24e4d41792695f03b5546863ac8116ace3facec0b2b224190919d38df762e45e  modelcontextprotocol-client-2.6.0.tgz
5246b08edcfb86f8958e9cfc653f2454a03d908ec22198365dc05a1ee2f774d8  modelcontextprotocol-core-2.6.0.tgz
11e2afae4775acd23e73cf4a131a395d2198eae3bddded177220fbdab9673cd2  opentelemetry-api-1.9.1.tgz
4b8999acb914830edcd3c5b8fec632b32c6bc759ac3edc86336f5a9e08ba7b92  path-key-3.1.1.tgz
c3d70bf3941d9e6f27af645197330d7b820ed2ae2730cb9f1df5c1e26a709dc6  pkce-challenge-5.0.2.tgz
9acba5bd18a51e9cdf5898380e4df63f803e1844def64ae1a46f88cff86d556e  shebang-command-2.0.0.tgz
fedbabaa6db26c6be0183f82777dfa852d59a62f8885de93bd32ebc28758958f  shebang-regex-3.0.0.tgz
a13adf5fddeb769655edce551e81fbb11904b9c9be76d95e41da8c4c499d4edc  which-2.0.2.tgz
84efd155bed93270286e793fc951be270b536cbd5b0eeb111f0fa3967201d698  zod-4.6.7.tgz
```

The SDK needs Node 20 or newer. The Node 18 floor leg reports a skip. The tarballs are
test-only; neither server gains a dependency.
