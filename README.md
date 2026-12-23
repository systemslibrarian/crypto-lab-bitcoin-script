# crypto-lab-bitcoin-script

## What It Is

An interactive model of **Bitcoin Script** — the tiny, stack-based language that defines who is allowed to spend each bitcoin — using **real cryptography in the browser**. The page composes [`@noble/secp256k1`](https://github.com/paulmillr/noble-secp256k1) and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) libraries to build a genuine **Pay-to-Public-Key-Hash (P2PKH)** spend end to end: a secp256k1 key pair, a HASH160 (SHA-256 → RIPEMD-160) commitment in the locking script, a real **legacy SIGHASH_ALL** preimage over a concrete one-input/one-output transaction, an **ECDSA** signature (low-S, DER-encoded) in the unlocking script, and a hand-rolled stack interpreter that executes `OP_DUP · OP_HASH160 · OP_EQUALVERIFY · OP_CHECKSIG` one step at a time. Nothing is faked: the signature math, the hashes, and the sighash are all the real thing, validated at boot against the textbook privkey = 1 key whose HASH160 is `751e76e8199196d454941c45d1b3a323f1433bd6` (address `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`). Keys are generated per session in memory and never persisted — this is **for education only**.

The lockfile selects `@noble/secp256k1` 3.2.0 and `@noble/hashes` 2.4.0. The secp256k1 publisher [states that the current rewrite has not been independently audited](https://github.com/paulmillr/noble-secp256k1/blob/04c95fb63085e862a14616ce5b86549fea56191c/README.md#security); its v1 audit does not establish an audit of this locked version. Signing and verification use `prehash: false` because the lab already computes the Bitcoin double-SHA256 digest. Compact 64-byte SDK signatures pass through the existing Bitcoin DER wrapper and SIGHASH_ALL byte. Regression tests independently verify those signatures with Node/OpenSSL and reject the extra-hash case.

## When to Use It

- **Connecting digital signatures to how Bitcoin actually works** — students who have seen ECDSA in isolation can watch a signature get *checked by a script* to release funds, closing the gap between "I understand signatures" and "I understand spending conditions".
- **Teaching the stack machine concretely** — step through a real P2PKH script and see each opcode push and pop a shared stack, rather than reading the opcodes as abstract names.
- **Showing why bad spends are rejected** — flip between a valid spend, a wrong public key, a forged signature, and a tampered transaction, and see exactly *where* and *why* each invalid attempt fails.
- **Motivating the move to Taproot** — the page frames P2PK → P2PKH → P2TR so the trade-offs (key exposure, size, privacy) are visible.
- **Do NOT treat this as a wallet, a node, or a consensus implementation.** It models the single-signature P2PKH path for teaching; it does not validate full transactions, enforce every consensus rule, or handle multisig/timelocks/Taproot key tweaks.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-bitcoin-script](https://systemslibrarian.github.io/crypto-lab-bitcoin-script/)**

A coin is locked to an owner's `pubKeyHash`. Pick one of four spend scenarios — **Valid spend**, **Wrong public key**, **Forged signature**, or **Tampered transaction** — and the page assembles the matching `scriptSig` (unlock) and `scriptPubKey` (lock), signs (or mis-signs) a real transaction, and shows the resulting stack program. Then **Step ▶** (or **Auto-run**) walks the execution: the token strip highlights the current opcode while the stack grows and shrinks beside a plain-language description of each step, ending in an **ACCEPT** or **REJECT** verdict. Three of the four scenarios reject — and each rejection is the security model working: the wrong key aborts at `OP_EQUALVERIFY` before the signature is even checked, while the forged signature and the tampered transaction both fail at `OP_CHECKSIG`. **⟳ New keys** regenerates the key pair; the page is dark throughout.

## What Can Go Wrong

- **A browser is not a vault:** keys generated in a web tab can be exposed by malicious extensions, cross-site scripting, or clipboard sniffers — never put real funds behind a browser-generated key.
- **Script reveals the public key on spend:** P2PKH hides the key behind a hash until spending, but once spent the key is public; reusing addresses erodes privacy. Quantum computers exist today. Fault tolerance controls errors. Q-Day for signatures would mean a quantum computer could forge signatures under real public keys in a practical time.
- **Signatures only commit to what the sighash covers:** the "tampered transaction" scenario shows that changing a signed field breaks the signature — but the flip side is that *un*signed fields (e.g. legacy malleability of the scriptSig) historically caused real bugs.
- **Historical foot-guns are real:** `OP_CHECKMULTISIG`'s off-by-one stack pop and an early value-overflow bug are reminders that even a deliberately small language is not bug-free.
- **This is not consensus-complete:** a real node enforces dozens of additional rules (script size limits, standardness, low-S/strict-DER policy, sequence/locktime semantics) that this teaching model does not.
- **Low-S is a policy boundary here:** the interpreter enables Bitcoin Core's `SCRIPT_VERIFY_LOW_S` standard-relay rule. A high-S legacy P2PKH signature is mathematically valid and may remain consensus-valid, but is non-standard and normally will not be relayed. The closed BIP-146 proposal is not treated as a deployed consensus rule.

## Real-World Usage

- P2PKH (`OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG`) secured the majority of historical Bitcoin transactions and is still widely seen on-chain.
- secp256k1 ECDSA with DER-encoded signatures and a SIGHASH byte is the exact signature format that appears inside real Bitcoin `scriptSig`/witness data.
- The same stack machine scales to richer conditions: multisig (`OP_CHECKMULTISIG`), timelocks (`OP_CHECKLOCKTIMEVERIFY` / `OP_CHECKSEQUENCEVERIFY`), and Lightning Network HTLCs.
- A Taproot (P2TR) key-path spend uses a Schnorr signature and keeps any committed scripts private. A script-path spend reveals the executed script leaf and its control block, which proves that the leaf belongs to the committed tree. See [BIP 341, Script validation rules](https://bips.dev/341/#script-validation-rules).

## How to Run Locally

Use Node.js 24, matching the application CI runtime.

```bash
git clone https://github.com/systemslibrarian/crypto-lab-bitcoin-script
cd crypto-lab-bitcoin-script
npm install
npm run dev
```

No environment variables, no API keys, no servers — everything runs client-side. The build bundles `@noble/secp256k1` and `@noble/hashes` into a single static JS file deployed straight to GitHub Pages, with no remote services and no telemetry. Additional scripts: `npm run build` (tsc + production build to `dist/`), `npm run preview` (serve the built `dist/` locally), and `npm test` (Vitest: engine known-answers, a jsdom run that drives the real stepper, and an axe-core WCAG 2 A/AA gate).

For browser verification, run `npx playwright install chromium`, then `npm run test:browser` and `npm run test:a11y`. The smoke suite uses installed Windows Edge when available and the installed Playwright Chromium on other systems. `CRYPTO_LAB_BROWSER_PATH` can select an existing browser executable for verification; it is not required by the application. Both browser suites gate the Pages deployment.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Deterministic ECDSA signing.** T. Pornin. Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA). RFC 6979, RFC Editor, 2013. [doi:10.17487/RFC6979](https://doi.org/10.17487/RFC6979). Reference for the deterministic nonce generation used by the signing library.
- **Lattice attacks on weak ECDSA nonces.** Joachim Breitner, Nadia Heninger. Biased Nonce Sense: Lattice Attacks Against Weak ECDSA Signatures in Cryptocurrencies. Financial Cryptography and Data Security 2019, Springer, pp. 3–20, 2019. [doi:10.1007/978-3-030-32101-7_1](https://doi.org/10.1007/978-3-030-32101-7_1). Applies lattice attacks to ECDSA signatures found in cryptocurrencies, Bitcoin among them, and recovers the private keys of signers whose nonces were biased; the Forged signature scenario assumes the attacker lacks the private key, and a weak nonce in a published scriptSig signature can give it away.
- **SHA-256.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defines the SHA-256 step in HASH160 and the double-SHA256 transaction digest.
- **Strict DER encoding.** Pieter Wuille. Strict DER signatures. BIP 66, assigned 10 January 2015. [Official BIP (no DOI listed)](https://bips.dev/66/). Encoding reference for the P2PKH signature wrapper.
- **Transaction malleability attacks.** Christian Decker, Roger Wattenhofer. Bitcoin Transaction Malleability and MtGox. Computer Security – ESORICS 2014, Springer, pp. 313–326, 2014. [doi:10.1007/978-3-319-11212-1_18](https://doi.org/10.1007/978-3-319-11212-1_18). Explains transaction malleability, where anyone relaying a transaction can alter its signature’s encoding, and with it the transaction ID, without invalidating the signature, and uses Bitcoin network traces to assess MtGox’s claim that such attacks caused its closure; the low-S rule in the High-S scenario exists to limit this malleability.
- **Taproot comparison.** Pieter Wuille, Jonas Nick, Anthony Towns. Taproot: SegWit version 1 spending rules. BIP 341, assigned 19 January 2020. [Official BIP (no DOI listed)](https://bips.dev/341/). Reference for the existing disclosure comparison; the executable spend model remains legacy P2PKH.
- **RIPEMD-160 hash construction.** Hans Dobbertin, Antoon Bosselaers, Bart Preneel. RIPEMD-160: A strengthened version of RIPEMD. Fast Software Encryption 1996, LNCS 1039, pp. 71–82, 1996. [doi:10.1007/3-540-60865-6_44](https://doi.org/10.1007/3-540-60865-6_44). The original RIPEMD-160 construction paper identifies the second hash in HASH160: RIPEMD-160(SHA-256(public key)). It defines the hash component, while Bitcoin separately defines its use in P2PKH locking scripts.
- **ECDSA in the digital signature standard.** National Institute of Standards and Technology (US). Digital Signature Standard (DSS). FIPS 186-5, NIST, 2023. [doi:10.6028/NIST.FIPS.186-5](https://doi.org/10.6028/NIST.FIPS.186-5). Normative ECDSA algorithm and signature-verification background for OP_CHECKSIG. Bitcoin’s secp256k1 parameters, transaction sighash and DER rules are separate; this reference does not claim that the Bitcoin curve or teaching app is FIPS approved.
- **Survey of Bitcoin smart contracts.** Nicola Atzei, Massimo Bartoletti, Tiziana Cimoli, Stefano Lande, Roberto Zunino. SoK: Unraveling Bitcoin Smart Contracts. Principles of Security and Trust (POST 2018), Springer, pp. 217–242, 2018. [doi:10.1007/978-3-319-89722-6_9](https://doi.org/10.1007/978-3-319-89722-6_9). Surveys the smart contracts proposed for Bitcoin, built from transactions and their scripts, in one formal notation that exposes subtleties in their informal descriptions; read it after the multisig, timelock and HTLC examples in Where these scripts show up.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records DOI and BIP metadata. This bibliography does not change the model’s existing consensus scope or library-audit statements.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Bitcoin Wallet](https://systemslibrarian.github.io/crypto-lab-bitcoin-wallet/)
- [ECDSA Forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)
- [Point Arithmetic](https://systemslibrarian.github.io/crypto-lab-ec-point-arithmetic/)
- [Hash Zoo](https://systemslibrarian.github.io/crypto-lab-hash-zoo/)
- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
