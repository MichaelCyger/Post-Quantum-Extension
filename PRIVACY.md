# Privacy policy

Post-Quantum Check is published by StyleKit.io. This policy describes what the extension does with information on your computer. Contact support@stylekit.io with questions.

## What the extension reads

When you open the popup, or when automatic checking is on, the extension reads the TLS handshake for the site in the active tab. That includes the address, the protocol, the key-exchange group, the cipher, and certificate fields Chrome already shows for that connection: the subject name, the issuer, the validity dates, and the signature algorithm.

It requests the site's favicon from that same site so Chrome will report the handshake. It does not read the page body, passwords, cookies, or form data.

## Where that information goes

The result is stored in the browser for the rest of the session, so the same site is not checked again on every click. Your choice of automatic or manual checking is stored locally too.

The extension does not send this information to StyleKit.io or to any other server. It does not sell it, share it, or use it for advertising. No one at StyleKit.io can read the sites you checked.

## Permissions

The extension uses Chrome's debugger interface for the moment it takes to read the handshake, then it detaches. Chrome shows its own debugging notice while that read happens. Host access is required because the check has to work on whichever site you have open.

## Changes

If this policy changes, the new version will replace this page. The Chrome Web Store listing will point at this page.

The use of information received from Google APIs will adhere to the [Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/user-data), including the Limited Use requirements.
