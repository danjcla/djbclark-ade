### Security

- Hardened shadow collector identity reads using the shared bounded UTF-8 JSON reader and a 64 KiB collector cap. Reject linked or nonregular inputs and keep atomic, private, no-overwrite publication of outcomes (#1892).
- Bound the read-only Git HEAD check and discard child output on errors. Ensure timeout cleanup handles descendants after their session leader exits (#1892).
