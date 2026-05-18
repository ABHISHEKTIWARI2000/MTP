**PUF-Based Lightweight Mutual Authentication Scheme Using One-Way Accumulator for IoT Devices**

**Overall Concept:**

The scheme provides secure and lightweight mutual authentication between IoT devices. It leverages RSA-based one-way accumulators for efficient management of group credentials after devices complete a one-time registration with a Central Authority (CA). A core security feature is the use of a unique Physical Unclonable Function (PUF) within each device to generate its fundamental secret ($x_i$). This secret is regenerated on demand rather than being stored, significantly enhancing resilience against physical tampering and memory compromise.

**I. Definitions**

- **PUF<sub>i</sub>(C)**: Physical Unclonable Function for node `i`.
- **H()**: Cryptographic hash function.
- **XOR ($\oplus$)**: Bitwise XOR.
- **ID<sub>A</sub>, ID<sub>B</sub>**: Node identifiers.
- **Nonce<sub>A,B</sub>**: Random + timestamp $(r, t)$.
- **$\Delta$**: Freshness threshold.
- **p, q, N = pq**: RSA parameters.
- **A**: Base value for accumulator.
- **Z**: Global accumulator value (held by CA).
- **W<sub>i</sub>**: Witness for node `i`.
- **C<sub>i</sub>**: PUF challenge for node `i`.
- **x<sub>i</sub>**: Stable secret derived from PUF: $x_i = PUF_i(C_i)$.

**II. Phase I: Registration (Secure Channel)**

This initial phase enrolls each IoT device ($Node_i$) with the CA and is performed over a secure channel.

1.  **CA Initialization (One-time by CA):**

    - The CA generates secret RSA primes $p, q$, computes the public modulus $N = p \cdot q$, and selects a public accumulator base $A$.

2.  **Node Secret Generation & Submission (by each $Node_i$):**

    - $Node_i$ selects/is assigned its PUF challenge $C_i$.
    - It computes its secret $x_i = PUF_i(C_i)$.
    - $Node_i$ securely sends its secret $x_i$ to the CA.

3.  **CA Processing (for a batch of $k$ nodes):**

    - The CA collects all $x_j$ and computes the global accumulator value $Z = A^{(x_1 \cdot x_2 \cdot \ldots \cdot x_k)} \pmod N$.
    - For each $Node_i$, the CA computes its unique witness $W_i = A^{(\prod_{j \neq i} x_j)} \pmod N$.
    - The CA securely sends $(W_i, N)$ to the corresponding $Node_i$.

4.  **Node Storage (by each $Node_i$):**
    - $Node_i$ stores its PUF challenge $C_i$, its witness $W_i$, and the public modulus $N$.
    - $x_i$ is _not_ stored; it is regenerated on demand using $PUF_i(C_i)$.

**Outcome of Phase I:** Each device holds $(C_i, W_i, N)$. The CA holds all $x_j$.

**III. Phase II: Mutual Authentication (Insecure Channel)**

This phase allows any two registered devices, Node A and Node B, to authenticate each other without CA involvement.

**Step 1: Node A to Node B (Authentication Request)**

1.  Node A generates a fresh nonce, $Nonce_A = (r_A, t_A)$.
2.  Node A regenerates its secret $x_A = PUF_A(C_A)$.
3.  Node A computes its accumulator value $Z_A = W_A^{x_A} \pmod N$.
4.  Node A computes the hash of its accumulator value: $Z_A^H = H(Z_A)$.
5.  Node A computes a keying material $K_A = H(Z_A \parallel ID_A \parallel ID_B \parallel Nonce_A)$.
6.  Node A creates a masked message $M_A = K_A \oplus Z_A^H$.
7.  Node A sends $(M_A, Nonce_A, ID_A, \text{AuthRequest})$ to Node B.

**Step 2: Node B Processing (Upon receiving Message 1)**

1.  Node B checks the freshness of $Nonce_A$ using its timestamp $t_A$. If stale ($T_{current} - t_A > \Delta$), it aborts.
2.  Node B regenerates its secret $x_B = PUF_B(C_B)$ (or $H(PUF_B(C_B))$).
3.  Node B computes its accumulator value $Z_B = W_B^{x_B} \pmod N$.
4.  Node B computes the hash of its accumulator value: $Z_B^H = H(Z_B)$.
5.  Node B attempts to recover $K_A$ by XORing $M_A$ with its own $Z_B^H$: $K'_A = M_A \oplus Z_B^H$.
6.  Node B independently computes the expected $K_A$ based on its $Z_B$: $K_B = H(Z_B \parallel ID_A \parallel ID_B \parallel Nonce_A)$.
7.  Node B verifies Node A by comparing $K'_A$ and $K_B$. If $K'_A \neq K_B$, Node B rejects the request and aborts. Otherwise, Node A is authenticated.

**Step 3: Node B to Node A (Authentication Response)**

1.  If Node A is authenticated, Node B generates its own fresh nonce, $Nonce_B = (r_B, t_B)$.
2.  Node B computes its keying material for the response $K'_B = H(Z_B \parallel ID_A \parallel ID_B \parallel Nonce_B)$. (Note: The image shows $ID_A$ before $ID_B$ here. Ensure consistency with $K_A$'s construction if the order of IDs matters, or if $Nonce_A$ should also be included for symmetry/security).
3.  Node B creates its masked response message $M_B = K'_B \oplus Z_B^H$.
4.  Node B sends $(M_B, Nonce_B, ID_B)$ to Node A.

**Step 4: Node A Verifies Node B (Upon receiving Message 2)**

1.  Node A checks the freshness of $Nonce_B$ using its timestamp $t_B$. If stale, Node A aborts.
2.  Node A uses its previously computed $Z_A$ and $Z_A^H$.
3.  Node A attempts to recover $K'_B$ by XORing $M_B$ with its own $Z_A^H$: $K''_B = M_B \oplus Z_A^H$.
4.  Node A independently computes the expected $K'_B$: $K''_A = H(Z_A \parallel ID_A \parallel ID_B \parallel Nonce_B)$. (Again, ensuring hash input consistency with $K'_B$).
5.  Node A verifies Node B by comparing $K''_B$ and $K''_A$. If $K''_B \neq K''_A$, authentication of Node B fails, and Node A aborts.
6.  If $K''_B = K''_A$, Node B is authenticated. Mutual authentication is successful.

**Outcome of Phase II:**
Node A and Node B have mutually authenticated each other. They have both implicitly verified that they share the correct understanding of $Z_{global}$ by being able to correctly compute $Z_A$ and $Z_B$ respectively, and use their hashes in the challenge-response mechanism.
