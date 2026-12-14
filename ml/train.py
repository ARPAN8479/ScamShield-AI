"""Offline model export. All additions to UCI are synthetic, including heldout.tsv."""
from pathlib import Path
from io import BytesIO
import sys, zipfile, hashlib, urllib.request, json, struct, gzip, re, unicodedata
import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix

base = Path(__file__).resolve().parent
asset = base.parent/'app/src/main/assets'
def normalize(s):
    s = unicodedata.normalize("NFKC", s[:4096]).lower()
    return re.sub('[0-9]+','0',re.sub('[^a-z0-9\u0900-\u0963\u0966-\u097f]+',' ',s).strip())

def words(s):
    w = s.split()
    return w + [a+' '+b for a,b in zip(w,w[1:])]
def chars(s):
    return [s[i:i+n] for n in (3,4,5) for i in range(len(s)-n+1)]

def synthetic():
    # Independently authored contexts and calls to action, paired by category.
    groups = [
        ("Your bank account will be blocked|SBI KYC expires today|Aapka khata band ho jayega|खाता बंद हो जाएगा|बैंक केवाईसी अधूरी है|Kyc update nahi hua",
         "update now via link|install kyc apk immediately|verify your identity urgently|अभी लिंक दबाएं|तुरंत ऐप इंस्टॉल करें|abhi verify karo"),
        ("Payment failed|Bank officer here|UPI refund pending|इनाम मिलेगा|रिफंड बाकी है|Cashback lene ke liye",
         "send OTP now|share the verification code|अपना ओटीपी बताएं|upi pin batao|scan QR to receive|पिन भेजें|otp bhejo"),
        ("Police notice|CBI cyber crime|नकली पासपोर्ट मिला|आप डिजिटल अरेस्ट हैं|Customs seized your parcel|Aap par case hai",
         "transfer money to avoid arrest|stay on video call|जेल से बचने के लिए पैसे भेजें|तुरंत जुर्माना भरें|abhi paise bhejo|digital arrest warrant issued"),
        ("Easy investment|Crypto profit|रोज कमाई|Invest karo|Share market tips|घर बैठे पैसा",
         "guaranteed returns|double your money|daily profit assured|पैसे डबल करें|गारंटी से कमाएं|paisa double hoga"),
        ("Online job offer|Part time tasks|घर से नौकरी|Work from home|Job chahiye|Free loan approved|तुरंत लोन|Loan mil jayega",
         "pay processing fee first|send deposit|pay joining charges now|पहले फीस भरें|रजिस्ट्रेशन शुल्क भेजें|pehle fees bharo|deposit karo abhi"),
        ("Lottery winner|You won a prize|KBC inaam|सरकारी योजना में इनाम|लॉटरी लगी है|Government subsidy approved",
         "claim your reward now|pay tax to claim|send bank details|इनाम लेने के लिए शुल्क दें|पैसे पाने के लिए लिंक खोलें|paise lene ke liye click karo"),
        ("Electricity disconnected tonight|बिजली काट दी जाएगी|Bijli bill baki hai|Parcel on hold|India Post delivery failed|पार्सल अटका है",
         "pay now on this link|install attached application immediately|pay small delivery fee|इस लिंक पर भुगतान करें|अभी डाउनलोड करें|abhi bill bharo|apk install kro"),
        ("I changed my number|Boss here in a meeting|मैं अस्पताल में हूं|Papa ka phone kharab hai",
         "send money immediately|buy gift cards now|जल्दी पैसे भेजो|jaldi transfer karo|send me the code")
    ]
    for left,right in groups:
        for a in left.split('|'):
            for b in right.split('|'):
                yield 1, a+' '+b
    routine = [
        ("HDFC Bank|Your account|UPI payment|Electricity bill|Loan payment|Deposit|KYC update|Salary|Bank transfer",
         "completed successfully|confirmed today|receipt available|processed as requested|statement available|thank you for your payment|visit your branch for details"),
        ("Bank staff will never ask for|Do not share|Never disclose|For your safety keep private|Do not tell anyone your",
         "your OTP|your UPI PIN|card details|password|personal information"),
        ("आपका भुगतान|बिजली बिल|केवाईसी|बैंक लेनदेन|आवेदन|आपका पार्सल|लोन",
         "सफल रहा|प्राप्त हुआ|की पुष्टि हुई|पूरा हो गया|के लिए धन्यवाद|की रसीद उपलब्ध है"),
        ("कल|आज|शाम को|दोस्त|मम्मी|भाई",
         "मिलते हैं|बात करेंगे|बैंक जाएंगे|बिल भर दिया|घर आ जाओ|ओटीपी मत बताना|नौकरी का इंटरव्यू है"),
        ("Aaj|Bhai|Didi|Kal|Papa|Mummy|Yaar",
         "ghar aana|kya haal hai|bank chalte hain|paise mil gaye|bill pay kar diya|parcel aa gaya|otp share mat karna|phone karna|job interview hai"),
        ("Your order|Courier|Job application|Your parcel|Monthly invoice|Police report|Requested refund",
         "is on the way|has been received|was delivered|is being processed|has been confirmed|has arrived")
    ]
    for left,right in routine:
        for a in left.split('|'):
            for b in right.split('|'):
                yield 0,a+' '+b

raw = (Path(sys.argv[1]).read_bytes() if len(sys.argv)>1 else
       urllib.request.urlopen("https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",timeout=90).read())
assert hashlib.sha256(raw).hexdigest()=='1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3'
held = [x.split('\t') for x in (base/'heldout.tsv').read_text().splitlines()]
reserved = {normalize(x[2]) for x in held}
assert len(reserved)==len(held)
labels={}
for line in zipfile.ZipFile(BytesIO(raw)).read('SMSSpamCollection').decode().splitlines():
    if '\t' in line:
        label,s=line.split('\t',1)
        t=normalize(s)
        if t and t not in reserved: labels.setdefault(t,int(label=='spam'))
train,test=train_test_split(sorted(labels),test_size=.2,random_state=41,stratify=[labels[x] for x in sorted(labels)])
n=len(train)
for label,s in synthetic():
    t=normalize(s)
    if t and t not in labels and t not in reserved:
        labels[t]=label
        train.append(t)
assert not (set(train)&set(test)) and not reserved.intersection(labels)
vec=[TfidfVectorizer(analyzer=a,min_df=2,max_features=f,sublinear_tf=True) for a,f in [(words,12000),(chars,32000)]]
X=hstack([v.fit_transform(train) for v in vec])
clf=LogisticRegression(C=6,class_weight='balanced',max_iter=800,random_state=41)
clf.fit(X,[labels[s] for s in train])
def predict(texts):
    return clf.predict_proba(hstack([v.transform(texts) for v in vec]))[:,1]
def metrics(texts,y):
    pred=predict(texts)>=.5
    return dict(n=len(y),precision=precision_score(y,pred),recall=recall_score(y,pred),
                f1=f1_score(y,pred),matrix_TN_FP_FN_TP=confusion_matrix(y,pred).tolist())
report=dict(uci_training=n,synthetic_training=len(train)-n,features=X.shape[1],uci_holdout=metrics(test,[labels[s] for s in test]))
for lang in ('all','en','hi','mix'):
    rows=[r for r in held if r[1]==lang or lang=='all']
    report['synthetic_'+lang]=metrics([normalize(s) for _,_,s in rows],[int(i) for i,_,_ in rows])
buf=BytesIO()
buf.write(struct.pack('>d',clf.intercept_[0]))
start=0
for v in vec:
    names=v.get_feature_names_out()
    buf.write(struct.pack('>i',len(names)))
    for i,name in enumerate(names):
        b=name.encode()
        buf.write(struct.pack('>H',len(b))+b+struct.pack('>ff',v.idf_[i],clf.coef_[0,start+i]))
    start+=len(names)
(asset/'model.ssm').write_bytes(gzip.compress(buf.getvalue(),mtime=0))
fixtures=[row[2] for row in held]+['Fee １２３! kyc UPI@123','नमस्ते 👋 7700','ab ka KYC?','😊','कृपया ₹५० भेजें']
with (base/'parity.tsv').open('w') as f:
    for s,p in zip(fixtures,predict(list(map(normalize,fixtures)))): print(p,s,sep='\t',file=f)
print(json.dumps(report,indent=2))
(base/'evaluation.json').write_text(json.dumps(report,indent=2)+'\n')
