# Alert explanation for non-technical stakeholders

Device h_66f375b1c633 was flagged for possible **Malware C2 beaconing** (model confidence 90%, risk score 91/100, severity CRITICAL).

**Why the system raised this alert (most important first):**
1. The regularity of repeated connections was **very regular, like a timer (timing variation 0.09)** (typical device: timing variation 0.86). Normal computers contact servers irregularly; malware 'checks in' with its controller on a timer. *(+22.1 points of confidence)*
2. The share of traffic going to a single server was **28%** (typical device: 15%). An unusually large share of its traffic went to one single server. *(+13.0 points of confidence)*
3. The number of different servers contacted was **19** (typical device: 25). On its own this is not alarming (lower than a typical device), but in combination with the signals above it matches the typical pattern of malware quietly 'phoning home' to an attacker. *(+13.0 points of confidence)*
4. The amount of data sent out was **26.5 KB** (typical device: 49.4 KB). On its own this is not alarming (lower than a typical device), but in combination with the signals above it matches the typical pattern of malware quietly 'phoning home' to an attacker. *(+9.7 points of confidence)*

**What happens next:**

- Sinkhole C2 domain & block destination IP at perimeter - done automatically
- Isolate host from network via EDR - done automatically
- Collect memory image for forensics - done automatically
- Open incident ticket - done automatically
