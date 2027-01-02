# R0NI as Emberwick Vale's main currency

Decision by Mac, 2027-01-01. Prototype only — no live network,
no real value. Nothing here is a promise of value or return.

## Direction

R0NI is incorporated into Emberwick Vale (the scavenger-hunt
game) as the main in-game currency, under an **earn-and-spend
only** model:

- Free to play. No entry fee.
- Players earn R0NI by solving clues and completing hunts.
- Players spend R0NI in-game (hints, cosmetics, and similar).
- No cash-out, no player-funded prize pool.

Entry-fee/prize and sponsor-funded models were considered and
not chosen for now. Any future paid model requires legal review
first (Oregon's material-degree chance test; identical hunt and
deterministic scoring remain locked design rules).

## Why

- First real utility loop for R0NI: play -> earn -> spend ->
  govern. 1 milli-R0NI = 1 vote-unit, so players who earn
  become voters; the player base and holder base converge.
- The 0.001 smallest denomination suits game-scale amounts.
- Game rewards are a concrete, capped emission path: issuance
  only under a governance-approved reward budget. No privileged
  minter (see the ACE mint-authority lesson); the wallet code
  has no mint path today and that stays true unless governance
  votes a capped policy in the open.

## Reward scale (chosen by Mac, 2027-01-01)

- 5 R0NI per solved clue.
- +25 R0NI completion bonus for finishing all 10 clues
  (perfect hunt = 75 R0NI).
- Hints cost 10 R0NI each.
- Wrong answers cost score only, not currency.
- Season reward budget is capped by governance vote; at this
  scale 1,000 perfect hunts pay 75,000 R0NI against the
  100,000 genesis supply, so the cap matters.

## Governance sequencing (decided 2027-01-01)

1. **10B max-supply proposal first** ("Choose max supply",
   options 1B / 10B / 100B, quorum 10,000 R0NI) — drafted,
   ready to file; filing is a signed `gov-propose` transaction.
2. **Post-quantum hybrid adoption proposal second** — adoption
   and tiered policy decided by token-weighted vote, because
   people involved in decisions have a vote. Ballot: tiered
   adoption / full adoption / design note only / reject.
   Prototype: `pq-hybrid/` (Ed25519 + ML-DSA-44, both
   signatures required, 256-bit `R0NI2-` addresses, tx v3).

## Mining: proof-of-play (adopted by Mac, 2027-01-01)

Solving clues is the mining. Issuance model:

- Each solved clue / completed hunt issues R0NI from the capped,
  governance-approved season pool at the reward scale above.
- On a station solve, the player's device runs a tiny
  EvoHash-11 nonce search (phone-light, fixed small difficulty)
  so the player literally mines a block fragment. The server
  validates the answer first: hashing alone earns nothing.
  Skill gates issuance; the hash is ceremony and anti-spam.
- No real proof-of-work: it would drain phone batteries,
  centralize to the biggest hardware, and break the
  identical-hunt fairness rule. Proof-of-skill keeps mining
  tied to the hunt everyone plays on equal footing.
- Anti-bot: server-validated answers, one reward per account
  per hunt round, rate limits, season cap.
- Each hunt round closes as a block: winners, payouts, and the
  round hash go into a public emission ledger anyone can audit
  against the voted cap.

## Points -> R0NI conversion (adopted by Mac, 2027-01-01)

Points stay the scoreboard; R0NI is the payout.

- Exchange rate: **20 points = 1 R0NI**.
- Solved clue: 100 points = **5 R0NI**.
- Time bonus: up to 50 points per clue = up to **2.5 R0NI**
  extra for a fast solve, same rate.
- Completion bonus: **+25 R0NI** for finishing all 10 clues.
- Wrong answer: -10 points, **no currency loss**.
- Perfect fast hunt: 1,500 points = 75 R0NI from clues and
  time bonuses, +25 completion = **100 R0NI even**.
- Payouts still come only from the capped, governance-approved
  season pool; the conversion does not change the cap.
