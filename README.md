# ziko-agent

Restricted SSH endpoint for ZIKO WATCHDOG nodes (forced command). Contains **no secrets**.

A node fetches `ziko-agent.sh` from a fixed tag and verifies its sha256 against the value the central server puts into the join command; any other content is refused.
