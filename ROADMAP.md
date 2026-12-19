# Educational prototype roadmap

- [ ] **01 · Separate services** — define FastAPI contracts for registration, issuance, submission and public verification. Keep the verifier independently runnable.
- [ ] **02 · Browser encryption** — move ballot preparation and audit openings to the client. Use WebCrypto for supported primitives and review remaining arithmetic independently.
- [ ] **03 · PostgreSQL** — enforce atomic token use and append-only writes with transaction tests.
- [ ] **04 · Multi-election** — scope identifiers, storage and public exports to one election. Test isolation across simultaneous sessions.
- [ ] **05 · React portals** — separate the voter, trustee and observer journeys after service boundaries are stable.
- [ ] **06 · EC-ElGamal** — compare a reviewed implementation with the educational finite-field version using identical ballot counts.
- [ ] **07 · Distributed key generation** — remove the trusted setup dealer and test interrupted ceremonies.
- [ ] **08 · Verifiable mix-net** — evaluate shuffle proofs and document remaining metadata exposure.

Each item needs a separate threat-model review. This roadmap does not qualify the prototype for real elections.
