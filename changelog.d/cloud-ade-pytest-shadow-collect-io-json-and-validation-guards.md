### Security

- Hardened shadow collector identity reads with the shared bounded UTF-8 JSON reader and a 64 KiB collector cap. Rejected linked or nonregular inputs and preserved atomic, private, no-overwrite publication of outcomes (#1892).
- Added bounds to the read-only Git HEAD check and discarded child output on errors. Extended timeout cleanup to descendants whose session leader had exited (#1892).
