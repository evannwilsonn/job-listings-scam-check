# Shadow test report

Brand-new items since 2026-10-26, last run 2026-12-18 (0 new today). Labels come from the source (university-moderated job board = real; university security team's published scam email = scam) and are not reviewed.

| | Scams caught | Real jobs flagged |
|---|---|---|
| Rules alone | 1/9 | 1/37 |
| Rules + shipped model | 5/9 | 2/37 |
| Rules + candidate model | 8/9 | 3/37 |

## Where the two models disagree

- 2026-10-26 · scam · flagged by candidate only (p 0.788 vs 0.847) · 09.16.2026: [EXT] Employment Offer ( Freelance Assistant Needed Urgently )  · https://security.arizona.edu/phishing_alerts
- 2026-11-10 · scam · flagged by candidate only (p 0.816 vs 0.814) · 11.08.2026 : [EXT] Job Employment ( Part - time Position ) · https://security.arizona.edu/phishing_alerts
- 2026-12-12 · legit · flagged by candidate only (p 0.816 vs 0.658) · Door-to-door Aptive Salesperson · https://www.byui.edu/help-wanted-postings/door-to-door-aptive-salesperson
- 2026-12-16 · scam · flagged by candidate only (p 0.677 vs 0.699) · 12.15.2026: [EXT] Job Employment ( Part - time Position ) · https://security.arizona.edu/phishing_alerts

## Real jobs flagged by either model

- 2026-10-26 · rules review · shipped 0.57 · candidate 0.708 · Package Delivery Driver · https://www.byui.edu/help-wanted-postings/package-delivery-driver
- 2026-11-10 · rules caution · shipped 0.929 · candidate 0.629 · Snowboard / Ski Instructors · https://www.byui.edu/help-wanted-postings/snowboard-ski-instructors-2
- 2026-12-12 · rules caution · shipped 0.816 · candidate 0.658 · Door-to-door Aptive Salesperson · https://www.byui.edu/help-wanted-postings/door-to-door-aptive-salesperson

## Scams missed by both

- 2026-12-10 · shipped 0.505 · candidate 0.453 · 12.09.2026: Alumni Equipment & Resource Allocation Opportunity  · https://security.arizona.edu/phishing_alerts
