## 🌟 **Lightweight and Adaptive mutual authentication scheme using RSA-Based One-Way Accumulator ** 🌟

This scheme consists of two phases: Node Registration and Mutual Authentication.

---

### **Phase 1: Node Registration with Central Authority (CA)**

**Goal:** Each node registers with the CA to obtain its unique witness $W_i$.

**Participants:**

- **CA (Central Authority):** A trusted entity.
- **Node_i:** Any network node wishing to participate in authentication.

**Setup (Performed by CA once, or when the set of nodes changes significantly):**


1. **CA: Generate Cryptographic Parameters**
    - Select two large, distinct prime numbers, `p` and `q`. (Kept secret by CA)
    - Compute the RSA modulus: $N = p \times q$. (`N` is public)
    - Choose an accumulator base (seed): $A$, where $s \in \mathbb{Z}_N^*$ (i.e., $A$ is relatively prime to $N$ and $1 < A < N$).
    - Epoch number: E ( Epoch is like iteration number)
    - Time interval: T_E ( time interval for each epoch)


**Registration Process (for each Node_i):**


Each epoch will run for T_E Time.

**Epoch:0**


So lets consider there are k nodes at the start of the network.

So for epoch 0 :

CA will keep S_0 set: Containing secrets and relevant information of each node joining in epoch 0.

1. **Node_i: Generate Secret**
    - Each `Node_i` (for $i=1, \dots, k$, where $k$ is the number of nodes being registered in this batch) generates its own unique secret value $X_i$. This $X_i$ is kept private by `Node_i`.
2. **Node_i: Securely Send Secret to CA**
    - `Node_i` transmits its secret $X_i$ to the CA via a pre-established secure channel (e.g., during provisioning, or using an existing secure protocol like TLS/DTLS if applicable).
    - *Message:* `Node_i -> CA: X_i`
    - CA collects all secrets $X_1, X_2, \ldots, X_k$ from the $k$ nodes.
3.**CA: Compute Global Accumulator Value (Z) and Individual Witnesses (W_i)**
    - *This step is performed by the CA **after** receiving secrets from all $k$ nodes in the current set.*
    
    P0 = product of all secrets of nodes joining in epoch 0.
    P0 = (\prod_{j=1}^{k} X_j)
    
    - **Compute the Common Accumulated Value Z_global:**
        - *Formula:* $Z_new = Z_old = A^{P0} \pmod N$
        
    Z0 = Global accumulator value in Epoch 0.
    
    - **Compute Witness W_i for each Node_i:** For each `Node_i` in the set $\{1, \dots, k\}$:
        - *Formula:* $W_i = A^{P0/Xi} \pmod N$
        *(This is $A$ raised to the product of all secrets except $X_i$.)*
4. **CA: Distribute Witness and N to Node_i**
    - CA sends the respective witness $W_i$, Epoch and the public modulus $N$ to each `Node_i`.
    - *Message:* `CA -> Node_i: (W_i, N, Epoch)`

**Outcome of Epoch 0:** Each successfully registered `Node_i` now securely stores its private $X_i$, its witness $W_i$,Epoch, and $N$.


**Epoch:1**


So lets consider there are m nodes sends join request in Epoch 1.

So for epoch 1 :

CA will keep S_1 set: Containing secrets and relevant information of each node joining in epoch 1.

1. **Node_i: Generate Secret**
    - Each `Node_i` (for $i=1, \dots, m$, where $m$ is the number of nodes being registered in this epoch) generates its own unique secret value $X_i$. This $X_i$ is kept private by `Node_i`.
2. **Node_i: Securely Send Secret to CA**
    - `Node_i` transmits its secret $X_i$ to the CA via a pre-established secure channel (e.g., during provisioning, or using an existing secure protocol like TLS/DTLS if applicable).
    - *Message:* `Node_i -> CA: X_i`
    - CA collects all secrets $X_1, X_2, \ldots, X_m$ from the $k$ nodes.
3.**CA: Compute Global Accumulator Value (Z) and Individual Witnesses (W_i)**
    - *This step is performed by the CA **after** receiving secrets from all $k$ nodes in the current set.*
    
    P1 = product of all secrets of nodes joining in epoch 1.
    P0 = (\prod_{j=1}^{m} X_j)
    
    - **Compute the Common Accumulated Value Z_global:**
        - *Formula:* $Z_new = Z_old^{P1} \pmod N$
        
    Z0 = Global accumulator value in Epoch 0.
    
    - **Compute Witness W_i for each Node_i:** For each `Node_i` in the set $\{1, \dots, k\}$:
        - *Formula:* $W_i = Z_old^{P1/Xi} \pmod N$
        *(This is $A$ raised to the product of all secrets except $X_i$.)*
4. **CA: Distribute Witness and N to Node_i**
    - CA sends the respective witness $W_i$, Epoch and the public modulus $N$ to each `Node_i`.
    - *Message:* `CA -> Node_i: (W_i, N, Epoch)`
    
 

5. **CA: Calculate Updated Individual Witnesses (W_i) for previously registered nodes in network**

For all the nodes registered in previous epochs,

CA will calculate new witness

After calculating witnesses for each of them,

CA will calculate,

    `W_i^new = W_i \oplus Z_old`

CA Will send new witness to all previously joined nodes using insecure channel.

6. **Previous registered Nodes: Retrieve new witness sent by CA**

Each node will calculate 

    `W_i = W_i^new \oplus Z_i`

and retrieve their new witness and then they will increase their EPOCH = EPOCH+1;


**Outcome of Epoch 1:** 

Each successfully registered `Node_i` in epoch 1 now securely stores its private $X_i$, its witness $W_i$,Epoch, and $N$.
And Previously registered nodes will receive their new witness and increase their epoch.

**If there is no new node joined then CA won't do anything and Epoch number will be same. Epoch number will increase only if new nodes are there.**

---

### **Phase 2: Mutual Authentication Between Node A and Node B**

This phase is done in insecure channel.

**Goal:** Two registered nodes, Node A (initiator) and Node B (responder), authenticate each other.

**Prerequisites:**

- Node A and Node B have successfully completed Phase 1.
- Node A can compute $Z_A = W_A^{X_A} \pmod N$ (which is $Z_{global}$).
- Node B can compute $Z_B = W_B^{X_B} \pmod N$ (which is $Z_{global}$).
- Let $H(\cdot)$ be a cryptographic hash function (e.g., SHA-256).
- Let $\Delta$ be the maximum acceptable time difference for nonce freshness.
- $ID_A, ID_B$ are the known identities of Node A and Node B.
- Each node has most recent Epoch number.



**Authentication Flow:**

1. **Node A -> Node B: Authentication Request**
    - **Node A computes:**
        1. Generate $Nonce_A = (R_A, t_A)$, where $R_A$ is random and $t_A$ is the current timestamp.
        2. $Z_A = W_A^{X_A} \pmod N$ (A's computation of $Z_{global}$)
            $Z_A^H = H(Z_A)$
        3. $K_A = H(Z_A \parallel ID_A \parallel ID_B \parallel Nonce_A)$
        4. $M_A = K_A \oplus Z_A^H$
    - **Node A sends to Node B:**
        - *Message 1:* `(M_A, Nonce_A, ID_A)`
2. **Node B: Processes Request and Responds**
    - **Node B receives `(M_A, Nonce_A, ID_A)` and computes:**
        1. Verify freshness of $Nonce_A$: Check if current time $T_B - t_A \le \Delta$. If not, abort.
        2. $Z_B = W_B^{X_B} \pmod N$ (B's computation of $Z_{global}$)
        $Z_B^H = H(Z_B)$
        3. $K_A^* = M_A \oplus Z_B^H$ (Attempt to recover $K_A$ using its own $Z_B$)
        4. $K_B = H(Z_B \parallel ID_A \parallel ID_B \parallel Nonce_A)$ (Calculate what $K_A$ should be, using its own $Z_B$)
        5. **Verify Node A:** Check if $K_A^* \stackrel{?}{=} K_B$.
            - If not equal, authentication of A fails. Abort.
            - If equal, Node A is authenticated to Node B. Proceed.
        6. Generate $Nonce_B = (R_B, t_B)$.
        7. $K_B' = H(Z_B \parallel ID_B \parallel ID_A \parallel Nonce_B \parallel Nonce_A)$ 
        8. $M_B = K_B' \oplus Z_B^H$
    - **Node B sends to Node A:**
        - *Message 2:* `(M_B, Nonce_B, ID_B)`
3. **Node A: Processes Response and Finalizes**
    - **Node A receives `(M_B, Nonce_B, ID_B)` and computes:**
        1. Verify freshness of $Nonce_B$: Check if current time $T_A - t_B \le \Delta$. If not, abort.
        2. $Z_A = W_A^{X_A} \pmod N$ (A's computation of $Z_{global}$, already known)
        3. $K_B^* = M_B \oplus Z_A^H$ (Attempt to recover $K_B'$ using its own $Z_A$)
        4. $K_A' = H(Z_A \parallel ID_B \parallel ID_A \parallel Nonce_B \parallel Nonce_A)$ (Calculate what $K_B'$ should be, using its own $Z_A$)
        5. **Verify Node B:** Check if $K_B^* \stackrel{?}{=} K_A'$.
            - If not equal, authentication of B fails. Abort.
            - If equal, Node B is authenticated to Node A. Mutual authentication is successful. Proceed.
    - **Node A sends to Node B:**
        - *Message 3:* `ACK` (e.g., a simple confirmation message)
4. **Node B: Receives ACK**
    - Upon receiving `ACK` from Node A, Node B also confirms the mutual authentication was successful.

**Outcome of Phase 2:**

- Node A and Node B have mutually authenticated each other.

---
