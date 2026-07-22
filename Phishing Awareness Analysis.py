# =============================================
# 🎣 PHISHING AWARENESS ANALYZER (Project 3)
# DecodeLabs | Batch 2026
# Ye tool email scan karke batayega ke ye safe hai ya nahi.
# =============================================

import re  # Regex library - pattern matching ke liye (jaise emails, links dhoondhna)

# ---------- FUNCTION 1: PHISHING CHECK KARNA ----------
def analyze_email(sender, subject, body):
    """
    Ye function email ke 3 hisson (Sender, Subject, Body) ko check karega.
    Red flags count karega aur akhir mein verdict (result) dega.
    """
    
    # Sab se pehle saare text ko lower case mein convert karo (taake matching easy ho)
    all_text = (sender + " " + subject + " " + body).lower()
    
    # Red flags store karne ke liye list
    red_flags = []
    
    # Points system: Jitne zyada points, utna khatarnak email
    score = 0

    # ---------- CHECK 1: URGENCY (Jaldbaazi) ----------
    urgency_words = ["immediate", "urgent", "as soon as possible", "within 24 hours", 
                     "expires", "act now", "don't delay", "limited time", "pending"]
    found = [word for word in urgency_words if word in all_text]
    if found:
        red_flags.append(f"🚨 Urgency (Jaldbaazi): '{', '.join(found)}' - Hacker aapko jaldbaazi mein galat decision lene ke liye keh raha hai.")
        score += 3  # Urgency bahut dangerous hai, zyada points

    # ---------- CHECK 2: AUTHORITY PRESSURE (Bade log ka dabaav) ----------
    authority_words = ["ceo", "director", "it department", "compliance", "legal action", 
                       "mandatory", "management", "board", "senior", "strictly confidential"]
    found = [word for word in authority_words if word in all_text]
    if found:
        red_flags.append(f"👑 Authority Pressure: '{', '.join(found)}' - Hacker bade logon ka naam use kar raha hai taake aap baghair soche maan jaayein.")
        score += 2

    # ---------- CHECK 3: SENSITIVE REQUESTS (Paise / Password) ----------
    sensitive_words = ["password reset", "verify your account", "wire transfer", "payment",
                       "credit card", "mfa", "otp", "2fa", "social security", "bank details",
                       "confirm your identity", "update billing", "refund"]
    found = [word for word in sensitive_words if word in all_text]
    if found:
        red_flags.append(f"💰 Sensitive Request: '{', '.join(found)}' - Ye cheezen maangna bilkul red flag hai! Real companies kabhi email se password nahi maangti.")
        score += 3

    # ---------- CHECK 4: GENERIC GREETING (Aapka naam nahi likha) ----------
    generic_greetings = ["dear user", "dear customer", "dear sir", "dear madam", "hello user", "valued customer"]
    found = [word for word in generic_greetings if word in all_text]
    if found:
        red_flags.append(f"👤 Generic Greeting: '{', '.join(found)}' - Real companies aapka real naam use karti hain, 'User' nahi likhti.")
        score += 1

    # ---------- CHECK 5: SUSPICIOUS LINKS / DOMAINS ----------
    # Regex se saare links dhoondho (http, https, bit.ly, tinyurl etc.)
    links = re.findall(r'(https?://[^\s]+|bit\.ly/[^\s]+|tinyurl\.com/[^\s]+)', all_text)
    
    suspicious_tlds = ['.top', '.xyz', '.click', '.secure', '.update', '.login', '.giveaway', '.rest']
    suspicious_links = []
    
    for link in links:
        # Agar link mein koi suspicious TLD (top, xyz) hai toh pakdo
        for tld in suspicious_tlds:
            if tld in link:
                suspicious_links.append(link)
                break
    
    if suspicious_links:
        red_flags.append(f"🔗 Suspicious Links: {', '.join(suspicious_links)} - Ye domains fake hain. Asli company (jaise Google) .com ya .in use karti hai, .top ya .xyz nahi.")
        score += 2

    # ---------- CHECK 6: THREATS (Dhamki) ----------
    threat_words = ["account suspended", "deactivated", "legal action", "file a complaint", 
                    "police", "arrest", "penalty", "termination"]
    found = [word for word in threat_words if word in all_text]
    if found:
        red_flags.append(f"⚠️ Threat/Dhamki: '{', '.join(found)}' - Dhamki de kar aapko dara raha hai taake aap jaldi se click karein.")
        score += 2

    # ---------- FINAL VERDICT (Result) ----------
    print("\n" + "=" * 60)
    print("📋 PHISHING ANALYSIS REPORT")
    print("=" * 60)
    
    # Sender aur Subject bhi display karo
    print(f"📧 Sender: {sender}")
    print(f"📝 Subject: {subject}")
    print("-" * 60)
    
    if not red_flags:
        print("✅ No Red Flags Found! Ye email Safe lag raha hai. (Phir bhi attachments mat kholna agar confirm nahi hai)")
        print("🟢 Verdict: SAFE")
    else:
        print("🚨 RED FLAGS DETECTED! Yeh email dangerous ho sakta hai.\n")
        for i, flag in enumerate(red_flags, 1):
            print(f"{i}. {flag}")
        
        print("-" * 60)
        print(f"📊 Total Risk Score: {score} / 13")
        
        # Score ke hisaab se final result
        if score >= 8:
            print("🔴 Verdict: MALICIOUS (Highly Dangerous) - Is email ko turant delete karo aur IT team ko report karo!")
        elif score >= 4:
            print("🟠 Verdict: SUSPICIOUS - Is email par bharosa mat karo. Sender ko phone karke confirm karo.")
        else:
            print("🟡 Verdict: LOW RISK - Thoda suspicious hai, lekin pakka nahi. Extra careful raho.")
    
    print("=" * 60 + "\n")


# ---------- MAIN PROGRAM (Interactive Menu) ----------
def main():
    print("=" * 50)
    print("   🎣 DECODELABS - PHISHING TRIAGE TOOL")
    print("   (Project 3: Human Firewall Builder)")
    print("=" * 50)
    
    while True:
        print("\n📋 Menu:")
        print("1. 🧐 Analyze a New Email")
        print("2. 📖 Show Pre-built Examples (Test Cases)")
        print("3. 🚪 Exit")
        
        choice = input("\n👉 Enter your choice (1/2/3): ")
        
        if choice == '1':
            print("\n--- Enter Email Details Below ---")
            sender = input("📧 Sender Email Address: ")
            subject = input("📝 Subject Line: ")
            print("📄 Body Text (Type below, press Enter twice to finish):")
            lines = []
            while True:
                line = input()
                if line == "":
                    break
                lines.append(line)
            body = "\n".join(lines)
            
            # Analysis function call karo
            analyze_email(sender, subject, body)
            
        elif choice == '2':
            print("\n📚 Sample Test Cases - Inmein se koi bhi copy karke analyze karein:\n")
            
            print("--- CASE 1: SAFE EMAIL (Real) ---")
            print("Sender: ali.ahmed@company.com")
            print("Subject: Meeting rescheduled to 3 PM")
            print("Body: Hi Ali, due to an urgent client call, I've moved our 2 PM meeting to 3 PM. Let me know if that works. Thanks, HR")
            print("\n")
            
            print("--- CASE 2: SUSPICIOUS / PHISHING (Fake Password Reset) ---")
            print("Sender: security@google-verify.top")
            print("Subject: ACTION REQUIRED: Your Gmail password expires in 24 hours")
            print("Body: Dear User, your Gmail password will expire in 24 hours. Click the link below to keep your password. If you do not reset, your account will be suspended. Verify now: http://google-login.secure-update.xyz")
            print("\n")
            
            print("--- CASE 3: MALICIOUS (CEO Fraud / Wire Transfer) ---")
            print("Sender: ceo.name@gmail.com (Display Name: CEO John)")
            print("Subject: URGENT: Confidential Wire Transfer")
            print("Body: Ali, I am in a meeting with the board. Process the attached wire transfer to vendor account immediately. This is Strictly Confidential. Do not discuss with finance team. Act now. Amount: $50,000.")
            print("\n")
            
            input("👆 Inmein se koi ek copy karo aur option 1 select karke paste kar ke dekhlo. Press Enter to continue...")
            
        elif choice == '3':
            print("\n👋 Thanks for using Phishing Triage Tool! Stay safe online!")
            break
        else:
            print("❌ Galat choice! Sirf 1, 2 ya 3 enter karo.")

# Program run karo
if __name__ == "__main__":
    main()