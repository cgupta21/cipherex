# CIPHEREX Password Generator Design (Phase 06)

Version: `0.6.0` (Owner-Verified: 160/160 Combined Local Coverage)

## Randomness & Unbiased Sampling

- **CSPRNG Source**: Exclusively `crypto.getRandomValues()` (32-bit `Uint32Array` buffer). Never falls back to `Math.random()`, timestamps, or predictable randomness.
- **Modulo-Bias Elimination**: For an effective alphabet of size $N$, `sampleUnbiasedIndex()` computes `limit = 2^32 - (2^32 mod N)` and rejects any drawn 32-bit unsigned integer $\ge \text{limit}$ before taking `value % N`.
- **Uniform Candidate Rejection**: To guarantee every selected character category appears at least once without introducing positional bias, `generatePasswords()` uniformly samples full length-$L$ candidate strings from the combined alphabet and rejects candidates missing any selected category (bounded by `MAX_CANDIDATE_ATTEMPTS = 256` per password and `MAX_REJECTION_DRAWS_PER_CALL = 200,000`).

## Character Sets & Configuration Bounds

- **Length**: Integer `8–128` (default `24`).
- **Quantity**: Integer `1–20` per generation (default `1`).
- **Categories**:
  - Uppercase (`A–Z`, 26 chars; 24 without ambiguous `I, O`)
  - Lowercase (`a–z`, 26 chars; 24 without ambiguous `l, o`)
  - Numbers (`0–9`, 10 chars; 8 without ambiguous `0, 1`)
  - Special (`!@#$%^&*()-_=+[]{}:;,.?/~`, 25 chars)
- **Full Effective Alphabet**: `87` characters (`81` with ambiguous characters excluded).

## Exact Entropy Calculation

- When $k$ required disjoint categories of sizes $n_1, \dots, n_k$ ($N = \sum n_i$) are mandatory, the valid password space $S$ is strictly smaller than $N^L$.
- CIPHEREX computes $|S|$ exactly with `BigInt` via the Inclusion-Exclusion Principle:
  $$|S| = \sum_{J \subseteq \{1..k\}} (-1)^{|J|} \left(N - \sum_{j \in J} n_j\right)^L$$
- Exact entropy is reported as $\log_2(|S|)$ bits, never $L \log_2(N)$ when $k \ge 2$.

## Privacy, Clipboard & Limitations

- Passwords exist only in transient application state and DOM nodes, are cleared on reset or route navigation, and are never written to `localStorage`, `sessionStorage`, IndexedDB, cookies, URLs, or console logs.
- Clipboard writes occur only on explicit user click; copied passwords may persist in the OS/system clipboard.
- JavaScript cannot guarantee physical RAM erasure of transient strings.
