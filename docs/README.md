---
title: QuantumBFT Documentation
description: QuantumBFT is a post-quantum Byzantine Fault Tolerant state machine replication platform.
footer:
  newsletter: false
---

# QuantumBFT (Dilithium5)

Welcome to the **QuantumBFT** documentation!

QuantumBFT is a quantum-resistant blockchain application platform. It performs Byzantine Fault Tolerant (BFT) State Machine Replication (SMR) using **CRYSTALS-Dilithium5** post-quantum digital signatures (NIST FIPS 204 Level 5).

## Core Architecture & Cryptography

QuantumBFT integrates post-quantum lattice-based cryptography:

- **Primary Algorithm**: CRYSTALS-Dilithium5 (NIST FIPS 204)
- **Security Level**: NIST Level 5 (256-bit post-quantum security)
- **Key Sizes**: 2592-byte Public Keys, 4864-byte Private Keys, 4595-byte Signatures
- **Protected Components**:
  - Validator vote & proposal signing
  - P2P Secret Connection identity authentication
  - ABCI validator set updates

For details on the Dilithium5 crypto package implementation, see `crypto/dilithium5/dilithium5.go`.

---

## Quick Links

- [Root Documentation](../README.md)
- [Quick Start Guide](guides/quick-start.md)
- [QuantumBFT Architecture](architecture/)
