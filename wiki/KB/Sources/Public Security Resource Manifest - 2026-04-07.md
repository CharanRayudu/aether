# Public Security Resource Manifest - 2026-04-07

**Back to [[Security Research Source Map]]**

---

## Purpose

This manifest is the large public resource queue for the AEGIS security knowledge base.

It is intentionally biased toward:
- high-signal web security research
- bug bounty methodology
- disclosed public reports
- agent-useful security knowledge
- payload and parser research

Status labels:
- `seeded` = already ingested into `research/raw-security/`
- `queued` = listed and ready for the next scrape/distill pass

---

## PortSwigger Research

| Status | Resource | Published | Focus |
|---|---|---|---|
| `seeded` | [Web Security Research Papers](https://portswigger.net/research) | live index | master hub for current research |
| `seeded` | [Research Articles](https://portswigger.net/research/articles) | live index | full article archive |
| `seeded` | [HTTP Request Smuggling Research](https://portswigger.net/research/request-smuggling) | hub | desync and smuggling hub |
| `seeded` | [Cross Site Scripting Research](https://portswigger.net/research/cross-site-scripting-research) | hub | XSS research hub |
| `seeded` | [Introducing the URL validation bypass cheat sheet](https://portswigger.net/research/introducing-the-url-validation-bypass-cheat-sheet) | 2024-09-03 | SSRF, CORS, open redirect, parser ambiguity |
| `seeded` | [New crazy payloads in the URL Validation Bypass Cheat Sheet](https://portswigger.net/research/new-crazy-payloads-in-the-url-validation-bypass-cheat-sheet) | see source | URL payload generation |
| `seeded` | [Splitting the email atom: exploiting parsers to bypass access controls (PDF)](https://portswigger.net/kb/papers/rclapqr/splitting-the-email-atom.pdf) | 2024-08-07 | parser discrepancy, access control bypass |
| `seeded` | [The Fragile Lock: Novel Bypasses For SAML Authentication](https://portswigger.net/research/the-fragile-lock) | see source | parser-level auth bypass |
| `seeded` | [Introducing HTTP Anomaly Rank](https://portswigger.net/research/introducing-http-anomaly-rank) | 2025-11-11 | response diffing, anomaly ranking |
| `seeded` | [Beware the false false-positive: how to distinguish HTTP pipelining from request smuggling](https://portswigger.net/research/how-to-distinguish-http-pipelining-from-request-smuggling) | see source | validation and false-positive control |
| `seeded` | [HTTP Desync Attacks: Request Smuggling Reborn](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn) | 2019-08-07 | desync research foundation |
| `seeded` | [Browser-Powered Desync Attacks](https://portswigger.net/research/browser-powered-desync-attacks) | 2022-08-10 | browser-triggered protocol anomalies |
| `seeded` | [Web Cache Entanglement](https://portswigger.net/research/web-cache-entanglement) | 2020-08-05 | cache poisoning, normalization |
| `seeded` | [Practical Web Cache Poisoning](https://portswigger.net/research/practical-web-cache-poisoning) | 2018-08-09 | cache poisoning methodology |
| `seeded` | [Responsible denial of service with web cache poisoning](https://portswigger.net/research/responsible-denial-of-service-with-web-cache-poisoning) | 2019-10-24 | DoS via cache poisoning |
| `seeded` | [Making HTTP header injection critical via response queue poisoning](https://portswigger.net/research/making-http-header-injection-critical-via-response-queue-poisoning) | see source | exploit escalation |
| `seeded` | [Cracking the lens: targeting HTTP's hidden attack-surface](https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface) | 2017-07-27 | hidden attack surface discovery |
| `seeded` | [Bypassing Web Cache Poisoning Countermeasures](https://portswigger.net/blog/bypassing-web-cache-poisoning-countermeasures) | see source | countermeasure bypasses |
| `seeded` | [Top 10 web hacking techniques of 2024](https://portswigger.net/research/top-10-web-hacking-techniques-of-2024) | 2025-02-04 | annual research shortlist |
| `seeded` | [URL validation bypass cheat sheet](https://portswigger.net/web-security/ssrf/url-validation-bypass-cheat-sheet) | academy | payload generation companion |

---

## HackerOne Articles

| Status | Resource | Published | Focus |
|---|---|---|---|
| `seeded` | [How To Find Broken Access Control Vulnerabilities in the Wild](https://www.hackerone.com/blog/how-find-broken-access-control-vulnerabilities-wild) | 2024-09-30 | BAC and IDOR methodology |
| `seeded` | [How To: Server-Side Request Forgery (SSRF)](https://www.hackerone.com/blog/how-server-side-request-forgery-ssrf) | 2017-06-14 | SSRF discovery and impact |
| `seeded` | [How to Find XSS](https://www.hackerone.com/blog/how-find-xss) | 2024-06-25 | XSS testing workflow |
| `seeded` | [How to Find XSS: Techniques Security Researchers Use in Real Environments](https://www.hackerone.com/blog/how-find-xss-techniques-security-researchers-use-real-environments) | 2026-04-01 | current XSS methodology |
| `seeded` | [Bug Bounty Reports - How Do They Work?](https://www.hackerone.com/blog/bug-bounty-reports-how-do-they-work) | 2016-07-19 | report structure and proof quality |
| `seeded` | [How a GraphQL Bug Resulted in Authentication Bypass](https://www.hackerone.com/blog/how-graphql-bug-resulted-authentication-bypass) | see source | auth bypass via alternate channel |
| `seeded` | [How a Business Logic Vulnerability Led to Unlimited Discount Redemption](https://www.hackerone.com/blog/how-business-logic-vulnerability-led-unlimited-discount-redemption) | see source | business logic and race conditions |
| `seeded` | [Hacker-Powered Data - Security Weaknesses and Embracing Risk with HackerOne](https://www.hackerone.com/blog/hacker-powered-data-security-weaknesses-and-embracing-risk-hackerone) | see source | vuln prevalence and program data |
| `seeded` | [Types of Weaknesses](https://docs.hackerone.com/en/articles/8475337-types-of-weaknesses) | help center | HackerOne weakness taxonomy |

---

## Intigriti Guides

| Status | Resource | Published | Focus |
|---|---|---|---|
| `seeded` | [Intigriti Hackademy](https://www.intigriti.com/blog/hackademy/) | hub | free learning hub |
| `seeded` | [Crafting your bug bounty methodology: A complete guide for beginners](https://www.intigriti.com/researchers/blog/hacking-tools/crafting-your-bug-bounty-methodology-a-complete-guide-for-beginners) | see source | methodology |
| `seeded` | [31 bite-sized tips, techniques, and bug bounty resources to kick off 2026](https://www.intigriti.com/blog/business-insights/31-bite-sized-tips-techniques-and-bug-bounty-resources-to-kick-off-2026) | see source | practical hunting tips |
| `seeded` | [Bug bounty glossary: common web application vulnerabilities](https://www.intigriti.com/blog/business-insights/bug-bounty-glossary-common-web-application-vulnerabilities) | see source | vulnerability overview |
| `seeded` | [IDOR: A complete guide to exploiting advanced IDOR vulnerabilities](https://www.intigriti.com/blog/intigriti-news/idor-a-complete-guide-to-exploiting-advanced-idor-vulnerabilities) | see source | advanced IDOR |
| `seeded` | [SSRF: A complete guide to exploiting advanced SSRF vulnerabilities](https://www.intigriti.com/researchers/blog/hacking-tools/ssrf-a-complete-guide-to-exploiting-advanced-ssrf-vulnerabilities) | see source | advanced SSRF |
| `seeded` | [Hunting for reflected XSS vulnerabilities: A complete guide](https://www.intigriti.com/researchers/blog/hacking-tools/hunting-for-reflected-xss-vulnerabilities) | see source | reflected XSS |
| `seeded` | [Hunting for DOM-based XSS vulnerabilities: A complete guide](https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-dom-based-xss-vulnerabilities) | see source | DOM XSS |
| `seeded` | [Exploiting business logic error vulnerabilities](https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-business-logic-error-vulnerabilities) | see source | logic flaws |
| `seeded` | [Exploiting JWT vulnerabilities: A complete guide](https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-jwt-vulnerabilities) | see source | JWT and session flaws |
| `seeded` | [Five easy ways to hack GraphQL targets](https://www.intigriti.com/researchers/blog/hacking-tools/five-easy-ways-to-hack-graphql-targets) | see source | GraphQL attack surface |
| `seeded` | [Cross-Site Scripting (XSS)](https://www.intigriti.com/researchers/hackademy/cross-site-scripting-xss) | hackademy | XSS reference |
| `seeded` | [Stored Cross-Site Scripting](https://www.intigriti.com/researchers/hackademy/cross-site-scripting-xss/stored-cross-site-scripting) | hackademy | stored XSS |
| `seeded` | [Reflected Cross-Site Scripting](https://www.intigriti.com/researchers/hackademy/cross-site-scripting-xss/reflected-cross-site-scripting) | hackademy | reflected XSS |
| `seeded` | [Server-Side Request Forgery (SSRF)](https://www.intigriti.com/hackademy/server-side-request-forgery-ssrf) | hackademy | SSRF reference |
| `seeded` | [Insecure Direct Object Reference (IDOR)](https://www.intigriti.com/hackademy/idor) | hackademy | IDOR reference |
| `seeded` | [XSS challenges](https://www.intigriti.com/blog/hackademy/xss-challenges/) | challenge hub | practice and payload ideas |

---

## Bugcrowd Guides And Disclosures

| Status | Resource | Published | Focus |
|---|---|---|---|
| `seeded` | [Top 10 Vulnerabilities](https://www.bugcrowd.com/resource/top-10-vulnerabilities/) | see source | prevalence and prioritization |
| `seeded` | [The guide to blind XSS: Advanced techniques for bug bounty hunters worth $250,000](https://www.bugcrowd.com/blog/the-guide-to-blind-xss-advanced-techniques-for-bug-bounty-hunters-worth-250000/) | see source | blind XSS |
| `seeded` | [How-To: Find IDOR Vulnerabilities for Large Bounty Rewards](https://www.bugcrowd.com/blog/how-to-find-idor-insecure-direct-object-reference-vulnerabilities-for-large-bounty-rewards/) | 2017-11-09 | IDOR methodology |
| `seeded` | [The Ultimate Guide to Finding and Escalating XSS Bugs](https://www.bugcrowd.com/blog/the-ultimate-guide-to-finding-and-escalating-xss-bugs/) | 2021-03-25 | XSS exploitation and escalation |
| `seeded` | [XSS Bugs that Prove the Danger in 'XSS-Fatigue'](https://www.bugcrowd.com/blog/xss-fatigue-realities-pitfalls-danger/) | 2016-10-10 | impact framing |
| `seeded` | [XSSpect: A browser extension to automate XSS injection](https://www.bugcrowd.com/blog/xsspect-a-browser-extension-to-automate-xss-injection/) | see source | XSS tooling |
| `seeded` | [Vulnerability Report ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“ Server-Side Request Forgery (SSRF)](https://bugcrowd.com/disclosures/ac6c2662-9c9c-4734-b653-8afcd001952f/vulnerability-report-server-side-request-forgery-ssrf) | see source | disclosed SSRF report |
| `seeded` | [Chaining csrf+XSS](https://bugcrowd.com/disclosures/6831f331-fa98-4deb-945e-ef1fd7713393/chaining-csrf-xss) | see source | disclosed exploit chain |
| `seeded` | [Host Header Injection & Open Redirection leading to Cross-Site Scripting (XSS)](https://bugcrowd.com/disclosures/3f102232-685e-4f53-ae90-1a1ba2392491/host-header-injection-open-redirection-leading-to-cross-site-scripting-xss) | see source | disclosed chain and triage nuance |
| `seeded` | [Reflected Cross-Site Scripting (XSS) on www.nasa.gov/search/search.jsp](https://bugcrowd.com/disclosures/419212b1-0074-4b1a-adfc-97de6dfbc711/reflected-cross-site-scripting-xss-on-www-nasa-gov-search-search-jsp) | see source | disclosed XSS case |
| `seeded` | [Reflected XSS in type parameter on nlsp.nasa.gov](https://bugcrowd.com/disclosures/73b472b1-f07a-4b20-bb70-ca3982064ae4/reflected-xss-in-type-parameter-on-nlsp-nasa-gov) | see source | resolved disclosed XSS |

---

## Orange Tsai Research

| Status | Resource | Published | Focus |
|---|---|---|---|
| `seeded` | [Confusion Attacks: Exploiting Hidden Semantic Ambiguity in Apache HTTP Server!](https://blog.orange.tw/posts/2024-08-confusion-attacks-en/) | see source | parser ambiguity and Apache exploitation |
| `seeded` | [How I Chained 4 vulnerabilities on GitHub Enterprise, From SSRF Execution Chain to RCE!](https://blog.orange.tw/posts/2017-07-how-i-chained-4-vulnerabilities-on/) | 2017-07-28 | SSRF to RCE chain |
| `seeded` | [How I Chained 4 Bugs (Features?) into RCE on Amazon Collaboration System](https://blog.orange.tw/posts/2018-08-how-i-chained-4-bugs-features-into-rce-on-amazon/) | see source | parser logic and exploit chaining |
| `seeded` | [How I Hacked Facebook Again! Unauthenticated RCE on MobileIron MDM](https://blog.orange.tw/posts/2020-09-how-i-hacked-facebook-again-mobileiron-mdm-rce/) | see source | parser logic, ACL bypass, RCE chain |
| `seeded` | [Orange Tsai Talks](https://blog.orange.tw/talks/) | talks hub | SSRF, parser logic, web exploitation talks |

---

## Detectify And Crowdsource Case Studies

| Status | Resource | Published | Focus |
|---|---|---|---|
| `seeded` | [Developing an exploitable-payload for File Disclosure in Pulse Secure Connect](https://blog.detectify.com/industry-insights/cve-2019-11510-developing-exploitable-payload-file-disclosure-pulse-secure-connect/) | see source | exploit development |
| `seeded` | [Crowdsource Success Story: From an Out-of-Scope Open Redirect to CVE-2020-1323](https://blog.detectify.com/industry-insights/crowdsource-success-story-from-an-out-of-scope-open-redirect-to-cve-2020-1323/) | see source | chain building from low severity |
| `seeded` | [How I hacked Facebook and received a $3,500 USD Bug Bounty](https://blog.detectify.com/industry-insights/how-i-hacked-facebook-and-received-a-3500-usd-facebook-bug-bounty/) | see source | stored XSS case study |
| `seeded` | [Bug Bounty and automation make a formidable pair together](https://blog.detectify.com/2018/09/20/bug-bounty-automation-formidable-pair/) | see source | automation + hunting strategy |

---

## Suggested Next Batches

1. Distill the queued PortSwigger parser and cache research.
2. Distill advanced Intigriti vulnerability-class guides into payload-pattern notes.
3. Convert the Bugcrowd disclosed reports into case-study notes.
4. Promote the strongest Orange Tsai papers into framework and parser notes.

---

## Related

- [[Security Research Notes]]
- [[Vulnerability Case Studies]]
- [[Payload Pattern Library]]
- [[Framework Security Notes]]
- [[Research Ingest Workflow]]