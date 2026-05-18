
## 🌟 **Lightweight and Adaptive Mutual Authentication Scheme using RSA-Based One-Way Accumulator** 🌟

This scheme consists of two phases: Node Operations (Registration, Deletion, Updates) and Mutual Authentication. It aims to be adaptive to nodes joining or leaving the network by using an epoch-based system. Witness updates use a lightweight XOR masking technique.

---

### **Phase 1: Node Operations with Central Authority (CA)**

Initial registration and secret ($X_i$) provisioning by CA are via a secure channel. Witness updates (due to additions or deletions) use an XOR mask derived from node-specific secrets and system state.

**Goal:** Nodes register with the CA to obtain their secret $X_i$ and initial witness $W_i$. As nodes join or leave, existing nodes' witnesses are updated to reflect the current set of active participants.

**Participants:**

-   **CA (Central Authority):** A trusted entity.
-   **Node_i:** Any network node.

**Setup (Performed by CA once):**

1.  **CA: Generate Cryptographic Parameters**
    -   Select two large, distinct prime numbers, `p` and `q`. (Kept secret by CA)
    -   Compute the RSA modulus: $N = p \times q$. (`N` is public)
    -   Compute $\phi(N) = (p-1)(q-1)$. (Kept secret by CA, used for exponent calculations and $X_i$ generation)
    -   Choose an accumulator base (seed): $A$, where $A \in \mathbb{Z}_N^*$ (`A` is public).
    -   Initialize current Epoch number: $e=0$. (Publicly known or announced by CA with updates)
    -   $H(\cdot)$: A cryptographic hash function (e.g., SHA-256, outputting $h_{len}$ bits, e.g., 256 bits).
    -   CA maintains a list of pending new node requests and a list of nodes marked for deletion.

**System Operation:**

The system operates in epochs. A new epoch $e$ is triggered when the CA processes pending node additions and/or deletions.

**Epoch 0: Initial Network Setup**

Let $k_0$ nodes join in this initial epoch.

1.  **Node_i: Request Registration (for $i=1, \dots, k_0$)**
    -   `Node_i` securely transmits its $ID_i$ to the CA.
    -   *Message:* `Node_i -> CA: ID_i` (Secure Channel)

2.  **CA: Generate Secret $X_i$, Compute Initial Global Accumulator and Witnesses**
    -   For each `Node_i` requesting registration:
        -   CA generates a unique secret value $X_i$ (e.g., 256 bits) for `Node_i`, ensuring $X_i$ is coprime to $\phi(N)$.
        -   CA stores $(ID_i, X_i)$ securely.
    -   Let $\{X_1, \dots, X_{k_0}\}$ be the set of generated secrets for this epoch.
    -   Compute the product of initial secrets' exponents:
        $P^{(0)}_{exp} = (\prod_{j=1}^{k_0} X_j) \pmod{\phi(N)}$.
    -   Compute the initial Global Accumulated Value:
        $Z^{(0)}_{global} = A^{P^{(0)}_{exp}} \pmod N$ (This value is $N_{bits}$ long, e.g., 2048 bits).
    -   For each `Node_i` in the initial set (with its CA-generated $X_i$):
        -   Compute its witness: $W_i^{(0)} = A^{(P^{(0)}_{exp} \cdot X_i^{-1}) \pmod{\phi(N)}} \pmod N$ ($N_{bits}$ long).

3.  **CA: Distribute Credentials and Parameters to Node_i**
    -   For each `Node_i`: CA securely sends its generated secret $X_i$, its witness $W_i^{(0)}$, and public parameters $N.
    -   *Message:* `CA -> Node_i: (X_i, W_i^{(0)}, N)` (Secure Channel)
    -   CA announces the current epoch $e=0$.

**Outcome of Epoch 0:** Each registered `Node_i` securely stores its private $X_i$ (received from CA), its witness $W_i^{(0)}$, and public parameters $N. They are aware of the current epoch $e=0$.

---

**Epoch `e` (where `e > 0`): Network Update Event**

This event is triggered by the CA to process pending node additions and/or deletions. Assume the network is currently in epoch $e-1$, with $Z^{(e-1)}_{global}$ as the accumulator value. CA announces the new epoch number $e$.

**Part A: Processing Node Additions**

1.  **CA: Collect New Node Information & Generate Secrets**
    -   For each new node request $(ID'_j)$:
        -   CA generates a unique secret $X'_j$ for `Node_j`, ensuring $X'_j$ is coprime to $\phi(N)$.
        -   CA stores $(ID'_j, X'_j)$ (e.g., in a temporary list for this epoch's new nodes).
    -   Let $\mathcal{X}_{join}$ be the set of newly generated secrets $X'_j$.

2.  **CA: Calculate Combined Exponent for New Nodes**
    -   If $\mathcal{X}_{join}$ is not empty: $P^{(e)}_{add\_exp} = (\prod_{X'_j \in \mathcal{X}_{join}} X'_j) \pmod{\phi(N)}$.
    -   If $\mathcal{X}_{join}$ is empty: $P^{(e)}_{add\_exp} = 1$.

**Part B: Processing Node Deletions**

1.  **CA: Collect Node Deletion Information**
    -   Let $\mathcal{X}_{del}$ be the set of secrets $X_r$ corresponding to nodes $(ID_r, X_r)$ that are marked for deletion from CA's active node storage.

2.  **CA: Calculate Combined Inverse Exponent for Deleted Nodes**
    -   If $\mathcal{X}_{del}$ is not empty:
        $P^{(e)}_{del\_prod\_exp} = (\prod_{X_r \in \mathcal{X}_{del}} X_r) \pmod{\phi(N)}$.
        $P^{(e)}_{del\_inv\_exp} = (P^{(e)}_{del\_prod\_exp})^{-1} \pmod{\phi(N)}$.
    -   If $\mathcal{X}_{del}$ is empty: $P^{(e)}_{del\_inv\_exp} = 1$.

**Part C: Updating Global State and Distributing Credentials/Witnesses for Epoch `e`**

1.  **CA: Calculate Overall Exponent Modifier for Epoch `e`**
    -   $P^{(e)}_{modifier\_exp} = (P^{(e)}_{add\_exp} \cdot P^{(e)}_{del\_inv\_exp}) \pmod{\phi(N)}$.

2.  **CA: Update Global Accumulated Value**
    -   $Z^{(e)}_{global} = (Z^{(e-1)}_{global})^{P^{(e)}_{modifier\_exp}} \pmod N$.

3.  **CA: Compute and Distribute Credentials for *Newly Added* Nodes (if $\mathcal{X}_{join}$ is not empty)**
    -   For each new `Node_j` (with its CA-generated secret $X'_j \in \mathcal{X}_{join}$):
        -   Witness $W'_j{}^{(e)} = ( (Z^{(e-1)}_{global})^{P^{(e)}_{del\_inv\_exp}} )^{ ((P^{(e)}_{add\_exp} \cdot (X'_j)^{-1}) \pmod{\phi(N)}) } \pmod N$.
    -   CA securely sends its generated secret $X'_j$, its witness $W'_j{}^{(e)}$, and public parameters $N, A$ to each new `Node_j`.
    -   *Message:* `CA -> New Node_j: (X'_j, W'_j{}^{(e)}, N, A)` (Secure Channel)

4.  **CA: Compute and Distribute Updated Witnesses for *Remaining Existing* Nodes**
    -   Let $\mathcal{S}_{remain}$ be the set of nodes that were active in $e-1$ and are *not* in $\mathcal{X}_{del}$.
    -   For each existing `Node_i` in $\mathcal{S}_{remain}$ (CA has its $X_i$, node possesses $W_i^{(e-1)}$):
        -   CA computes the required new witness $W_i^{(e)}$ ($N_{bits}$ long):
            $W_i^{(e)} = (W_i^{(e-1)})^{P^{(e)}_{modifier\_exp}} \pmod N$.
        -   **Lightweight Secure Distribution of $W_i^{(e)}$:**
            1.  CA computes the base hash block for the mask ($h_{len}$ bits):
                $P_{mask\_block\_i} = H(X_i \parallel Z^{(e-1)}_{global})$.
                *(CA retrieves $X_i$ from its storage. $Z^{(e-1)}_{global}$ is the value CA computed).*
            2.  CA constructs the full $N_{bits}$ mask by repeating $P_{mask\_block\_i}$:
                $K_{mask\_i} = P_{mask\_block\_i} \parallel P_{mask\_block\_i} \parallel \dots \parallel P_{mask\_block\_i}$
                (Repeated $N_{bits} / h_{len}$ times).
            3.  CA computes the encrypted witness: $C_i = W_i^{(e)} \oplus K_{mask\_i}$.
            4.  CA sends $(C_i, \text{epoch}=e)$ to `Node_i` (can be over an insecure channel). The epoch number $e$ is sent to help the node confirm it's processing the correct update.
                *Message:* `CA -> Node_i: (C_i, e)`

5.  **Existing Node_i (in $\mathcal{S}_{remain}$): Retrieve Updated Witness**
    -   Upon receiving $(C_i, e_{recvd})$ from CA:
        1.  Node_i checks if $e_{recvd}$ is the expected next epoch (i.e., its current epoch $e_{curr} + 1$). If not, it may query CA or pend. Assume $e_{recvd}$ is correct and set internal $e = e_{recvd}$.
        2.  `Node_i` computes its local version of the previous global accumulator:
            $Z_{local}^{(e-1)} = (W_i^{(e-1)})^{X_i} \pmod N$.
        3.  `Node_i` computes the base hash block for its mask:
            $P_{mask\_block\_i} = H(X_i \parallel Z_{local}^{(e-1)})$.
        4.  `Node_i` constructs the full $N_{bits}$ mask $K_{mask\_i}$ by repeating $P_{mask\_block\_i}$.
        5.  `Node_i` decrypts to obtain its new witness: $W_i^{(e)} = C_i \oplus K_{mask\_i}$.
        6.  `Node_i` replaces $W_i^{(e-1)}$ with $W_i^{(e)}$ and updates its current epoch to $e$.

6.  **CA: Finalize Node List**
    -   If $\mathcal{X}_{join}$ was not empty, CA formally adds these nodes to its main active node storage.
    -   If $\mathcal{X}_{del}$ was not empty, CA removes $(ID_r, X_r)$ for all $X_r \in \mathcal{X}_{del}$ from its active node storage.

**No Network Changes:** If no nodes are pending addition and no nodes are due for deletion processing, the CA does not increment $e$. $Z_{global}$ and all node witnesses remain unchanged.

**Outcome of Epoch `e`:**
-   All newly joined nodes securely store their CA-generated $X'_j$, their witness $W'_j{}^{(e)}$, $N, and are aware of epoch $e$.
-   All nodes marked for deletion are now logically removed.
-   All *remaining* previously registered nodes have updated their witnesses to $W_i^{(e)}$ and are aware of epoch $e$.
-   All active registered nodes can compute $Z^{(e)}_{global}$.

**Important Considerations for Deletion:**
-   The CA's generation of $X_i$ (coprime to $\phi(N)$) is crucial for the robustness of the deletion mechanism.

---
### **Phase 2: Mutual Authentication Between Node A and Node B**

This phase is done in an insecure channel. It assumes both nodes are registered and have up-to-date witnesses for the current epoch $e$.

**Goal:** Two registered nodes, Node A and Node B, authenticate each other.

**Prerequisites:**

-   Node A and Node B have successfully completed Phase 1 and possess up-to-date witnesses ($W_A^{(e)}, W_B^{(e)}$) for the current global accumulator $Z^{(e)}_{global}$.
-   Node A can compute $Z_A = (W_A^{(e)})^{X_A} \pmod N$ (which should be $Z^{(e)}_{global}$).
-   Node B can compute $Z_B = (W_B^{(e)})^{X_B} \pmod N$ (which should be $Z^{(e)}_{global}$).
-   $H(\cdot)$ is the same cryptographic hash function (e.g., SHA-256, outputting $h_{len}$ bits).
-   $\Delta$ is the maximum acceptable time difference for nonce freshness.
-   $ID_A, ID_B$ are the known identities of Node A and Node B.

**Authentication Flow:**

1.  **Node A -> Node B: Authentication Request**
    -   **Node A computes:**
        1.  Generate $Nonce_A = (R_A, t_A)$, where $R_A$ is random and $t_A$ is the current timestamp.
        2.  $Z_A = (W_A^{(e)})^{X_A} \pmod N$ (A's computation of $Z^{(e)}_{global}$)
        3.  $Z_A^H = H(Z_A)$ ($h_{len}$ bits)
        4.  $K_A = H(Z_A \parallel ID_A \parallel ID_B \parallel Nonce_A)$ ($h_{len}$ bits)
        5.  $M_A = K_A \oplus Z_A^H$ ($h_{len}$ bits)
    -   **Node A sends to Node B:**
        -   *Message 1:* `(M_A, Nonce_A, ID_A)`

2.  **Node B: Processes Request and Responds**
    -   **Node B receives `(M_A, Nonce_A, ID_A)` and computes:**
        1.  Verify freshness of $Nonce_A$: Check if current time $T_B - t_A \le \Delta$. If not, abort.
        2.  $Z_B = (W_B^{(e)})^{X_B} \pmod N$ (B's computation of $Z^{(e)}_{global}$)
        3.  $Z_B^H = H(Z_B)$
        4.  $K_A^* = M_A \oplus Z_B^H$ (Attempt to recover $K_A$ using its own $Z_B^H$)
        5.  $K_A^{expected} = H(Z_B \parallel ID_A \parallel ID_B \parallel Nonce_A)$ (Calculate what $K_A$ should be)
        6.  **Verify Node A:** Check if $K_A^* \stackrel{?}{=} K_A^{expected}$.
            -   If not equal, authentication of A fails. Abort.
            -   If equal, Node A is authenticated to Node B. Proceed.
        7.  Generate $Nonce_B = (R_B, t_B)$.
        8.  $K_B' = H(Z_B \parallel ID_B \parallel ID_A \parallel Nonce_B \parallel Nonce_A)$
        9.  $M_B = K_B' \oplus Z_B^H$
    -   **Node B sends to Node A:**
        -   *Message 2:* `(M_B, Nonce_B, ID_B)`

3.  **Node A: Processes Response and Finalizes**
    -   **Node A receives `(M_B, Nonce_B, ID_B)` and computes:**
        1.  Verify freshness of $Nonce_B$: Check if current time $T_A - t_B \le \Delta$. If not, abort.
        2.  $Z_A = (W_A^{(e)})^{X_A} \pmod N$ (already known)
            $Z_A^H = H(Z_A)$ (already known)
        3.  $K_B^* = M_B \oplus Z_A^H$ (Attempt to recover $K_B'$)
        4.  $K_B'^{expected} = H(Z_A \parallel ID_B \parallel ID_A \parallel Nonce_B \parallel Nonce_A)$ (Calculate what $K_B'$ should be)
        5.  **Verify Node B:** Check if $K_B^* \stackrel{?}{=} K_B'^{expected}$.
            -   If not equal, authentication of B fails. Abort.
            -   If equal, Node B is authenticated to Node A. Mutual authentication is successful. Proceed.
    *(Optional: Node A could send an ACK to Node B, but mutual authentication is achieved at Node A by this point).*

**Outcome of Phase 2:**

-   Node A and Node B have mutually authenticated each other based on their ability to compute the current $Z^{(e)}_{global}$.

