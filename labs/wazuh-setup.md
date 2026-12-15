# Wazuh Home Lab Setup

Single-node Wazuh SIEM running in Docker on my Kali Linux laptop, with a Wazuh agent on the same machine.

## Environment
- Host: Kali Linux installed directly on a laptop (not a VM), 8 CPU cores, ~7.6 GiB RAM, 16 GiB swap
- Docker 29.10.2, Docker Compose v5.8.1
- Wazuh 4.14.7 (manager, indexer, dashboard), `wazuh-docker` single-node deployment
- Agent: wazuh-agent 4.14.7, same version as the manager (the agent must not be newer than the manager)

## Setup steps
1. Check the kernel setting the indexer needs: `sysctl vm.max_map_count` (needs at least 262144; mine was 1048576).
2. Clone the Wazuh Docker repo at the release tag, outside this repo:
   `git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.7`
3. Generate TLS certificates: `docker compose -f generate-indexer-certs.yml run --rm generator`
4. Start the stack: `docker compose up -d`
5. Open the dashboard at https://localhost and accept the self-signed certificate warning.
6. Install and start the agent on the host, pointing at the manager:
   `sudo WAZUH_MANAGER='127.0.0.1' dpkg -i ./wazuh-agent_4.14.7-1_amd64.deb`
   `sudo systemctl enable --now wazuh-agent`
7. Confirm the agent shows as active in the dashboard.

## Problems I hit
- **Not enough RAM:** with two browsers open, only ~3 GiB was available. Closing Chrome and most Firefox tabs brought it to ~4 GiB, enough to run the stack with swap as a safety net.
- **Certificates folder "Permission denied":** the generator sets container-user ownership on `config/wazuh_indexer_ssl_certs/`. Use `sudo ls` to look; do not chmod it.
- **Dashboard login:** uses the indexer admin account from `docker-compose.yml`, not the internal dashboard service account.

- **Vulnerability Detection feed fills the disk:** Wazuh's `vd_updater/tmp` directory (inside the `wazuh_queue` volume) left ~18 GB of leftover download chunks after syncing its CVE feed, filling my disk to 100%. Fix: `sudo rm -rf` the contents of that `tmp/` folder (safe, confirmed no open file handles with `lsof` first). Found it by checking `docker system df -v` and `du` on each volume individually.

## Security notes
- By default the stack publishes ports (443, 9200, 1514, 1515, 55000) on all interfaces, so anyone on the same network can reach them. The default admin password is public. Run it only on a trusted network, or bind ports to localhost.
- Stop it when not in use: `docker compose down` (never `-v`, which deletes the data volumes).

## Results
- Agent connected and reported a CIS Linux benchmark scan (191 checks).
- Generated failed-sudo alerts and investigated them: see `investigations/failed-sudo-wazuh.md`.

## Next
- Victim VM in VirtualBox with a Wazuh agent, for attack simulation (SSH brute force).
