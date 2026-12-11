# contracts

> **Under active development.** Not ready to run. Not audited. Do not use with real funds.

Ethereum L1 contracts for GothamDEX, built with Foundry.

The contracts hold user funds and settle batches posted by the validator
committee:

- **Vault:** deposits, withdrawals with Merkle proofs against finalized roots.
- **BatchManager:** accepts batch headers signed by more than two thirds of the committee
  (BLS12-381, EIP-2537), keeps roots pending until the challenge window ends.
- **Registries:** validators, access nodes, markets, releases.
- **Forced queue and escape hatch:** users can force withdrawals and exit on
  their own if validators stop or censor.
- **Fraud proofs:** typed challenges for invalid signatures, reused nonces and
  out-of-limit prices.

No admin role can move user funds. Every parameter has hard limits.

## Status

Under active development: the team is still updating this repository, and
setup and build instructions will be added once it is ready. Not audited. Do
not use with real funds.

## License

Apache-2.0
