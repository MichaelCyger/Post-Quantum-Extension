# Post-Quantum Check

A browser extension that tells you whether the page you are looking at negotiated a post-quantum TLS key exchange.

## Bottom line

Open a site, and the toolbar icon reports the connection your browser just made. A green circle with a check, and a green **PQ** badge, means the session keys used post-quantum cryptography (PQC). A red ring, and a red **NO** badge, means they did not. Click the icon (or press `Alt+Shift+Q`) and the popup says whether those keys are PQC, and whether the SSL certificate is. The group name, protocol, cipher, and issuer sit under Technical details.

<a href="https://github.com"><img src="images/github.png" width="45%" align="left" vspace="8" alt="github.com. The session keys are not PQC, and the badge is red."></a>
<a href="https://notify.domains"><img src="images/notify-domains.png" width="45%" align="right" vspace="8" alt="notify.domains. The session keys are PQC. The SSL certificate is not PQC yet, and the badge is green."></a>
<br clear="all">

*[github.com](https://github.com) negotiated classical session keys, so the badge is red. [notify.domains](https://notify.domains) negotiated post-quantum session keys, so the badge is green. On both visits the SSL certificate is still not PQC.*

<img src="images/help.png" width="45%" vspace="8" alt="The question mark opens a note that sits above the cards.">

The **?** to the right of the heading explains why the popup stops at those two lines.

Those two are the whole list for the connection in the tab. A website is PQC, in the sense browsers and CDNs use in 2026, when the session keys were agreed with a post-quantum algorithm. The SSL certificate is the other half, and it is still classical almost everywhere.

The cipher, such as AES-128-GCM, does not change the verdict. It encrypts the data after the keys exist. A quantum computer would have to recover that key first, which is what the session-key line is about.

Anything else people put on a server checklist is a different connection, and this popup cannot see it. That includes the CDN's hop to the origin, SSH, outbound calls, a private network, and DNS. The group name, protocol, and issuer stay under Technical details because they are the evidence for those two lines, not extra tests.

With Automatic on, each site is checked once per browser session. Chrome shows a short debugging notice while it reads the connection. Turn Automatic off and the extension waits for **Check again**.

## Why

The worry this is built for is called harvest now, decrypt later. Someone can record encrypted traffic today and keep it. A future quantum computer that breaks today's elliptic-curve key agreement could then recover the session keys and read the recording. The symmetric cipher, AES or ChaCha20, is not the piece that falls over. Once a session key is established, AES-128-GCM stays confidential. The piece that has to change is how the two sides agree on that key.

The practical fix shipping in browsers and CDNs in 2026 is a hybrid key exchange. The handshake runs a classical algorithm and a post-quantum algorithm together. Chrome's name for the common one is `X25519MLKEM768`: X25519 plus ML-KEM-768, the NIST standard. If a quantum computer later breaks X25519, the traffic stays confidential as long as ML-KEM holds.

A server operator can be "post-quantum" on several different connections at once: customers' browsers to the CDN, the CDN back to the origin, SSH into the box, outbound calls the server makes, and a private mesh such as Tailscale. Those are separate handshakes. A checklist that marks all of them is a status board for the machines, not a single switch.

Customers are on the first line of that list. Signing in does not open a direct path to the origin. If the DNS record is proxied (Cloudflare's orange cloud, or a Cloudflare Tunnel), every request still goes browser, then the CDN edge, then the tunnel or the origin. A login cookie changes what the origin sends back. It does not change the path. If the proxy is turned off and DNS points straight at the origin, the CDN hop is gone, and the browser negotiates with the origin itself. This extension reports whichever host your browser actually talked to.

## What a green result means

On [notify.domains](https://notify.domains) the popup marks the session keys PQC. Open Technical details and the group is `X25519MLKEM768`, "Hybrid ML-KEM-768 and X25519." The keys were established with both algorithms. A recording of that traffic stays confidential if the post-quantum half holds, even when a quantum computer can break the elliptic curve. On that visit the protocol is QUIC and the cipher is AES-128-GCM. By the definition browsers and CDNs are using in 2026, that connection is post-quantum safe for key exchange.

The certificate line is a different question.

The SSL line is the signature on the TLS certificate the server presented during the handshake. That certificate is what proves the server controls the domain. It is the same certificate a public certificate authority issues. Let's Encrypt, Sectigo, Google Trust Services, and the rest of the public WebPKI sign almost every certificate today with a classical algorithm, ECDSA or RSA. For notify.domains the signature is ECDSA with SHA-256 and the issuer, under Technical details, is WE1, a Cloudflare certificate authority. GitHub's certificate is the same kind of signature, issued by Sectigo. Post-quantum signatures, such as ML-DSA, are not yet what browsers trust for ordinary websites.

So the certificate can be classical while the key exchange is post-quantum. They do different jobs:

- The key exchange protects the session against a recording that someone tries to decrypt later.
- The certificate signature authenticates the server's identity. That part is still classical for now.

The popup says this on purpose. The SSL certificate pill reads "Not PQC yet," and the text underneath says the classical signature is separate from the session keys.

## What a red result means

[github.com](https://github.com) in the first screenshot negotiated `X25519` alone. That is a classical elliptic curve. Traffic recorded from that connection could be decrypted later by a quantum computer that breaks X25519. The page is still HTTPS, the protocol is TLS 1.3, and the cipher is AES-128-GCM. None of that makes the key exchange post-quantum.

A red **NO** is also what you get for a page with no TLS at all. The popup then says the page is not encrypted.

Other classical groups you may see are `P-256`, `P-384`, and older TLS 1.2 names such as `ECDHE_RSA`. An obsolete hybrid from the Kyber draft (`X25519Kyber768Draft00`) still counts as post-quantum, and the popup says it is the older draft rather than ML-KEM.

## The bar Chrome shows the first time

The first time the extension reads a site, Chrome draws its own bar across the top of the window:

!["Post-Quantum Check" started debugging this browser, with a Cancel button](images/debugging-notice.png)

*Chrome's notice. It appears because the extension has to read the handshake through the same interface as DevTools. It is not a remote debugging session.*

Chrome does not let an ordinary extension ask "which key-exchange group did this tab negotiate?" The Security panel in DevTools shows it, under key exchange. This extension reads that same field, so Chrome treats the read as debugging and shows the bar. The extension attaches, reads the handshake for that site, and detaches. It does not reload the page, it does not stay attached, and it does not send the result anywhere. The result stays in the browser until you quit.

Each site is checked once per browser session. Moving from one page to another on the same site reuses that result, so the bar does not come back on every click. A different site is a new check, and the bar can show again for that site.

**Cancel** turns automatic checks off. Chrome would otherwise let the extension attach again, and the bar would return immediately. The popup says automatic checks are off. Turn **Automatic** back on, then click **Check again**, when you want it reading new sites on its own.

## Install it

Submitted to the Chrome Web Store as Post-Quantum Check, offered by StyleKit.io. It is pending review (item `dkefcejbeglookigajciamdamfmkldde`), so the listing is not public yet. Until it is published, load the folder yourself. The folder you select is the one that contains `manifest.json`.

In Google Chrome:

1. Open `chrome://extensions`.
2. Turn on **Developer mode**. The switch is on the extensions page, in the top right.
3. Click **Load unpacked**.
4. Choose this folder.

Chrome warns that the extension can read site data and debug the browser. That is the permission it uses to see the handshake. After you accept it, visit a normal `https://` page and click the icon.

Chrome 120 is the oldest version that can load it. Desktop Chrome has offered `X25519MLKEM768` by default since Chrome 131. On an older Chrome, a red badge can mean your browser never asked for the hybrid group, even when the site would have agreed to it. Use Chrome 131 or newer if you want the badge to reflect a browser that actually offers post-quantum key exchange.

The same unpacked folder loads in other Chromium browsers that support this extension API. Turn on developer mode on that browser's extensions page, then use Load unpacked:

| Browser | Extensions page |
|---|---|
| Microsoft Edge | `edge://extensions` |
| Brave | `brave://extensions` |
| Opera | `opera://extensions` |
| Vivaldi | `vivaldi://extensions` |
| Arc | `chrome://extensions`, when Arc exposes it |

Edge, Brave, Opera, and Vivaldi are Chromium. A current version of each negotiates the same kind of handshake Chrome does, and the badge reports what that browser agreed. Arc is Chromium too, and can load this the same way when its extensions page shows Developer mode and Load unpacked.

Firefox and Safari cannot run it. Their extension platforms do not provide the Chrome debugger interface this uses to read the key-exchange group.

After an update to the files, click the reload button on the extension's card at `chrome://extensions`.

## When it checks

Automatic checking follows the active tab. When a page finishes loading, the extension reads the handshake if that site has not been checked yet in this browser session. Open the popup on a tab that has not been checked and it reads it then. **Check again** reads it once more, even if a result is already stored.

There is nothing to check on `chrome://` pages, the new tab page, or other browser pages. A certificate error page often cannot be inspected either. Chrome refuses the read, and the popup says so instead of inventing a group.

## What this does not cover

The badge is the browser-to-host hop only.

It does not tell you whether a CDN's connection onward to the origin is post-quantum. It does not tell you about SSH, outbound calls the server makes, or a private network such as Tailscale. It does not turn a classical certificate into a post-quantum one. Those are real parts of a server checklist, and they are invisible from the tab you have open.
