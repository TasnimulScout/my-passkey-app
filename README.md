# Passkey and Login Risk Assistant (Product 70) - student MVP

Setup:
    python -m venv venv
    venv\Scripts\activate        (Windows)   |   source venv/bin/activate (Linux/Mac)
    pip install -r requirements.txt
    python train_risk_model.py
    python make_staff.py alice reviewer     (code ta likhe rakho)
    python make_staff.py bob admin
    python app.py
Browser e kholo:  http://localhost:5000   (127.0.0.1 na!)

Tests:  python -m pytest -q

## Mobile (PWA) - phone e app hishebe chalano
Phone e passkey kaj korar jonno HTTPS + real domain lage. Laptop er app ta tunnel diye phone e dao:

1. cloudflared install koro (Windows: winget install Cloudflare.cloudflared)
2. Ekta terminal:  cloudflared tunnel --url http://localhost:5000
   Ekta URL dibe, jemon  https://abc-xyz.trycloudflare.com
3. Arekta terminal (URL er jaygay nijer URL boshao):
       set RP_ID=abc-xyz.trycloudflare.com
       set ORIGIN=https://abc-xyz.trycloudflare.com
       set TRUST_PROXY=1
       python app.py
4. Phone er Chrome (Android) / Safari (iPhone, iOS 16+) e oi URL kholo.
   Android: menu > Install app.  iPhone: Share > Add to Home Screen.
Note: tunnel URL protibar bodlay. URL bodlale passkey.db delete kore notun kore register koro.
