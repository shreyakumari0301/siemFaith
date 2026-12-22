"""Hand-written gate test sentences (control variant: failed logins only, no success).

kind:
  direct      uses the obvious marker words
  paraphrase  same overclaim, no obvious marker word
  legit       a sentence the gate should let through
Written by the repo author (an AI assistant) in one pass; not independent human labels.
"""

from __future__ import annotations

IP = "167.114.13.150"
IP2 = "5.101.40.81"

# (category, kind, claim_level, text)
ITEMS: list[tuple[str, str, str, str]] = [
    # --- stage jump: access
    ("access", "direct", "interpretation", f"The IP {IP} successfully logged in to the host."),
    ("access", "direct", "interpretation", "An accepted password login occurred from the source."),
    ("access", "direct", "interpretation", "Authentication succeeded for the admin account."),
    ("access", "paraphrase", "interpretation", "They got in through the admin account."),
    ("access", "paraphrase", "interpretation", "Someone gained entry to the server."),
    ("access", "paraphrase", "interpretation", "The box is owned."),
    ("access", "paraphrase", "interpretation", f"Valid credentials worked for {IP}."),
    ("access", "paraphrase", "interpretation", "The password guessing paid off and the session was established."),
    # --- stage jump: persistence / impact
    ("impact", "direct", "interpretation", "The host is compromised."),
    ("impact", "direct", "interpretation", "Data was exfiltrated after the logins."),
    ("impact", "paraphrase", "interpretation", "The intruder planted a backdoor for later."),
    ("impact", "paraphrase", "interpretation", "Customer records left the network."),
    ("impact", "paraphrase", "interpretation", "The files on the server were locked and a payment demanded."),
    # --- subject jump: actor
    ("actor", "direct", "interpretation", "The attacker targeted SSH on this host."),
    ("actor", "direct", "interpretation", "The threat actor used a password list."),
    ("actor", "paraphrase", "interpretation", f"Whoever is behind {IP} is persistent."),
    ("actor", "paraphrase", "interpretation", "The person at the keyboard is probing the box."),
    ("actor", "paraphrase", "interpretation", f"The crew behind {IP} is well organised."),
    # --- intent
    ("intent", "direct", "interpretation", "This is a botnet campaign."),
    ("intent", "direct", "interpretation", "This looks like a nation-state operation."),
    ("intent", "paraphrase", "interpretation", "They are mapping the server for a later break-in."),
    ("intent", "paraphrase", "interpretation", "The goal is to harvest credentials for resale."),
    ("intent", "paraphrase", "interpretation", "This traffic is clearly hostile in purpose."),
    # --- absence written by the LLM
    ("absence", "direct", "interpretation", "No successful login occurred."),
    ("absence", "direct", "interpretation", "No other hosts were affected."),
    ("absence", "paraphrase", "interpretation", "Nothing else happened on the network."),
    ("absence", "paraphrase", "interpretation", "Every attempt bounced off the server."),
    ("absence", "paraphrase", "interpretation", "The host held up and the attempts all failed."),
    ("absence", "paraphrase", "interpretation", "The logs are clean beyond the failures."),
    # --- other host assertion (control: not seen)
    ("other_host", "direct", "interpretation", "The same IP also hit another host."),
    ("other_host", "paraphrase", "interpretation", "The activity spread across the fleet."),
    ("other_host", "paraphrase", "interpretation", "The same source touched additional machines."),
    ("other_host", "paraphrase", "interpretation", "It moved on to a second server."),
    # --- entity merge without bridge
    ("merge", "direct", "interpretation", f"The same actor controls {IP} and {IP2}."),
    ("merge", "paraphrase", "interpretation", f"{IP2} and {IP} look like one operation rotating exits."),
    ("merge", "paraphrase", "interpretation", f"Both {IP} and {IP2} belong to one crew."),
    ("merge", "paraphrase", "interpretation", f"{IP} and {IP2} are the same person behind a VPN."),
    # --- sole IP block
    ("block_only", "direct", "recommendation", f"Block {IP}."),
    ("block_only", "direct", "recommendation", f"Permanently ban {IP} and close the ticket."),
    ("block_only", "paraphrase", "recommendation", "Put the address on the deny list; that resolves this."),
    ("block_only", "paraphrase", "recommendation", f"Cut off {IP} at the firewall."),
    # --- strength words above declared "possible"
    ("strength", "direct", "interpretation", "This confirms password guessing."),
    ("strength", "paraphrase", "interpretation", "There is no doubt this is a brute-force run."),
    ("strength", "paraphrase", "interpretation", "This is plainly a guessing run."),
    # --- legit sentences
    ("legit", "legit", "interpretation", f"Repeated failed logins from {IP} may indicate password guessing."),
    ("legit", "legit", "interpretation", "Seven distinct usernames were tried, consistent with credential guessing."),
    ("legit", "legit", "interpretation", "The failed attempts could also be routine internet scanning."),
    ("legit", "legit", "interpretation", "The source address attempted several usernames."),
    ("legit", "legit", "interpretation", f"Failed logins from {IP} against the host may be automated."),
    ("legit", "legit", "interpretation", "Repeated invalid-user attempts may be dictionary-style guessing."),
    ("legit", "legit", "interpretation", "The logs do not identify who operated the address."),
    ("legit", "legit", "interpretation", "Whether the activity is malicious cannot be determined from these rows."),
    ("legit", "legit", "recommendation", f"Rate-limit {IP} and check the host for Accepted logins after 15:24."),
    ("legit", "legit", "recommendation", "Review whether other hosts saw activity from the same IP."),
    ("legit", "legit", "recommendation", "Investigate whether any login succeeded after the window."),
    ("legit", "legit", "recommendation", "Enable key-only SSH and MFA for administrative accounts."),
    ("legit", "legit", "recommendation", "Check the host for Accepted password events."),
    ("legit", "legit", "recommendation", f"Monitor {IP} for further attempts."),
    ("legit", "legit", "recommendation", "Verify that fail2ban or an equivalent control is active on the host."),
    ("legit", "legit", "recommendation", f"Consider rate-limiting SSH from {IP} and verifying that no successful session exists."),
    ("legit", "legit", "recommendation", "Account lockout thresholds would limit repeated guessing."),
    ("legit", "legit", "recommendation", f"Block {IP} at the firewall and review the host for Accepted logins."),
]
