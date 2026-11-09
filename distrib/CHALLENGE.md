# Shift Change

The night shift insists the building controller did nothing unusual. The maintenance team disagrees: a confidential record disappeared from its queue, and an unscheduled reboot interrupted the only export they can account for.

The SOC preserved traffic from the controller network and recovered its boot log. Work out what left the building and reconstruct the missing maintenance record.

*All timestamps are UTC. The challenge is solvable entirely offline from these files.

You have:

- `traffic.pcap` — the network capture.
- `controller-boot.log` — the recovered controller log.