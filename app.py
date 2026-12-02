import streamlit as st
import csv, io, os, glob, math, random, hashlib
from collections import Counter, defaultdict
from datetime import datetime
import plotly.express as px

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "data", "demo_network.csv")
st.set_page_config(page_title="ResiNet-IDAM", layout="wide")
st.markdown("""
<style>
.stApp{background:#071426;color:#eaf2ff}
section[data-testid="stSidebar"]{background:#0b1d33;border-right:1px solid #203b5c}
.block-container{padding-top:1.3rem;max-width:1500px}
h1,h2,h3{color:#f3f7ff!important}
div[data-testid="stMetric"]{background:#102641;border:1px solid #244565;padding:13px;border-radius:10px}
div[data-testid="stMetricLabel"]{color:#a9bfd8!important}
.stButton>button{background:#1769aa;color:white;border:0;border-radius:7px}
</style>
""", unsafe_allow_html=True)

ROOT=os.path.dirname(os.path.abspath(__file__))
DATA=os.path.join(ROOT,"data")
PAGES=["Zero-Day Intrusion Detection","Identity & Access Management","Zero-Trust Security","Adaptive Monitoring","IT-OT Infrastructure Protection"]

ATTACKS={
"benign":("Normal Traffic","Ordinary network communication labelled as benign in the dataset."),
"dos hulk":("DoS – High-Volume Request Attack","A denial-of-service traffic pattern involving a high volume of requests."),
"dos goldeneye":("DoS – Service Disruption","A denial-of-service traffic pattern intended to disrupt service availability."),
"dos slowloris":("DoS – Slow Connection Attack","A slow-connection pattern that attempts to keep server connections occupied."),
"dos slowhttptest":("DoS – Slow HTTP Attack","A slow-HTTP traffic pattern associated with exhausting server connection resources."),
"heartbleed":("Heartbleed – OpenSSL Vulnerability Traffic","Traffic labelled as Heartbleed in this dataset. Heartbleed was a vulnerability affecting certain OpenSSL versions.")
}
FEATURES=["Destination Port","Flow Duration","Total Fwd Packets","Total Backward Packets","Total Length of Fwd Packets","Total Length of Bwd Packets","Fwd Packet Length Max","Fwd Packet Length Min","Fwd Packet Length Mean","Bwd Packet Length Max","Bwd Packet Length Min","Bwd Packet Length Mean","Flow Bytes/s","Flow Packets/s","Flow IAT Mean","Flow IAT Std","Fwd Packets/s","Bwd Packets/s","Min Packet Length","Max Packet Length","Packet Length Mean","Packet Length Std","Packet Length Variance","Down/Up Ratio","Average Packet Size","Subflow Fwd Packets","Subflow Fwd Bytes","Subflow Bwd Packets","Subflow Bwd Bytes","Active Mean","Idle Mean"]

def norm(s): return " ".join(str(s).strip().lower().replace("_"," ").split())
def col(headers,*names):
    m={norm(h):h for h in headers}
    for n in names:
        if norm(n) in m:return m[norm(n)]
    return None
def num(v):
    try:
        x=float(str(v).strip().replace(",",""))
        return x if math.isfinite(x) else None
    except:return None
def label_info(raw): return ATTACKS.get(norm(raw),(str(raw),"Traffic category as recorded in the uploaded CSV."))
def parse_network(binary,name,cap=2500):
    txt=io.TextIOWrapper(binary,encoding="utf-8-sig",errors="replace",newline="")
    try:
        reader=csv.DictReader(txt); headers=reader.fieldnames or []
        if not headers: raise ValueError("CSV is empty or has no header row.")
        labelcol=col(headers,"Label","Class","Target")
        feats=[]
        for f in FEATURES:
            c=col(headers,f)
            if c and c not in feats:feats.append(c)
        if len(feats)<3: feats=[h for h in headers if norm(h) not in ("label","class","target")][:30]
        counts=Counter(); buckets=defaultdict(list); numeric=defaultdict(list); preview=[]; total=0
        rng=random.Random(42)
        for row in reader:
            if not row or not any(v is not None for v in row.values()):continue
            total+=1
            lab=(row.get(labelcol) or "Unlabelled").strip() if labelcol else "Unlabelled"
            if not lab:lab="Unlabelled"
            counts[lab]+=1
            if len(preview)<300:preview.append(row)
            if labelcol:
                item=[num(row.get(f)) for f in feats]
                bucket=buckets[lab]
                if len(bucket)<cap:bucket.append((item,lab))
                else:
                    j=rng.randint(1,counts[lab])
                    if j<=cap:bucket[j-1]=(item,lab)
            if total<=25000:
                for f in feats:
                    v=num(row.get(f))
                    if v is not None and len(numeric[f])<25000:numeric[f].append(v)
        model=[]
        for b in buckets.values():model.extend(b)
        return {"name":name,"headers":headers,"labelcol":labelcol,"total":total,"labels":dict(counts),"features":feats,"model":model,"numeric":dict(numeric),"preview":preview}
    finally:
        try:txt.detach()
        except:pass

@st.cache_data(show_spinner=False)
def load_local(path,mtime,size):
    with open(path,"rb") as f:return parse_network(f,os.path.basename(path))
def parse_audit(raw):
    rd=csv.DictReader(io.StringIO(raw.decode("utf-8-sig",errors="replace")))
    return rd.fieldnames or [],[r for r in rd if r and any(v is not None for v in r.values())]
def metrics(items):
    cs=st.columns(len(items))
    for c,(k,v) in zip(cs,items):c.metric(k,v)
def summary_rows(d):
    out=[]
    for raw,n in sorted(d["labels"].items(),key=lambda x:x[1],reverse=True):
        name,meaning=label_info(raw)
        out.append({"Traffic category":name,"Original CSV label":raw,"Records":n,"Share (%)":round(n*100/max(d["total"],1),2),"Meaning":meaning})
    return out
def audit_data():
    if "audit" not in st.session_state:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "zero_trust_audit_report.csv")
        if os.path.exists(path):
            try:
                with open(path, "rb") as f:
                    h, r = parse_audit(f.read())
                st.session_state["audit"] = (h, r, "zero_trust_audit_report.csv")
            except Exception as e:
                st.error(f"Could not load audit CSV: {e}")

    up = st.file_uploader(
        "Upload or replace access audit CSV (optional)",
        type=["csv"],
        key="audit_file"
    )

    if up:
        try:
            h, r = parse_audit(up.getvalue())
            st.session_state["audit"] = (h, r, up.name)
        except Exception as e:
            st.error(f"Could not read audit CSV: {e}")

    return st.session_state.get("audit")

with st.sidebar:
    st.markdown("## ResiNet-IDAM")
    st.caption("Network Security & Access Monitoring")
    page=st.radio("MAIN OBJECTIVES",PAGES)
    st.divider()
    st.caption("Five project objectives")
files=glob.glob(os.path.join(DATA,"*.csv"))
localnet=None; localaudit=None
for f in files:
    if any(x in os.path.basename(f).lower() for x in ("audit","trust")):localaudit=f
    else:localnet=f
if "network" not in st.session_state:st.session_state.network=None
if "audit" not in st.session_state and localaudit:
    try:
        with open(localaudit,"rb") as f:
            h,r=parse_audit(f.read());st.session_state.audit=(h,r,os.path.basename(localaudit))
    except:pass
if st.session_state.network is None and localnet:
    try:
        with st.spinner("Reading network CSV for the first time..."):
            st.session_state.network=load_local(localnet,os.path.getmtime(localnet),os.path.getsize(localnet))
            st.session_state.network_name=os.path.basename(localnet)
    except Exception as e:st.error(f"Could not load network CSV: {e}")
d=st.session_state.network

if page=="Zero-Day Intrusion Detection":
    st.title(page);st.caption("Network dataset analysis, attack breakdown and model evaluation.")
    up=st.file_uploader("Upload a network traffic CSV",type=["csv"],key="network_file")
    if not d and os.path.exists("demo_network.csv"):
        try:
            with st.spinner("Loading network dataset..."):
                with open("demo_network.csv", "rb") as f:
                    d = parse_network(io.BytesIO(f.read()), "demo_network.csv")
            st.session_state.network = d
            st.session_state.network_name = "demo_network.csv"
            st.success("Network dataset loaded automatically.")
        except Exception as e:
            st.error(f"Dataset loading failed: {e}")
    if up:
        key=hashlib.md5(up.getvalue()[:500000]+str(up.size).encode()).hexdigest()
        if st.session_state.get("upload_key")!=key:
            try:
                with st.spinner("Analysing uploaded CSV. Large files may take a little time..."):
                    d=parse_network(io.BytesIO(up.getvalue()),up.name)
                st.session_state.network=d;st.session_state.network_name=up.name;st.session_state.upload_key=key
                st.success("New CSV analysed and selected as the active dataset.")
            except Exception as e:st.error(f"CSV analysis failed: {e}")
    d=st.session_state.network
    if d:
        st.success("Active dataset: "+st.session_state.get("network_name",d["name"]))
        benign=sum(v for k,v in d["labels"].items() if norm(k) in ("benign","normal"))
        metrics([("Total traffic records",f"{d['total']:,}"),("Normal / benign",f"{benign:,}"),("Other labelled records",f"{d['total']-benign:,}" if d["labelcol"] else "N/A"),("Traffic categories",len(d["labels"]))])
        st.subheader("Traffic category details")
        st.dataframe(summary_rows(d),use_container_width=True,hide_index=True)
        if d["labels"]:
            rows=[{"Category":label_info(k)[0],"Records":v,"Original label":k} for k,v in d["labels"].items()]
            fig=px.bar(rows,x="Category",y="Records",color="Category",hover_data=["Original label"],title="Normal traffic and attack-category distribution")
            fig.update_layout(template="plotly_dark",paper_bgcolor="#071426",plot_bgcolor="#071426",height=430,xaxis_title="")
            st.plotly_chart(fig,use_container_width=True)
            st.subheader("Understand an attack category")
            opts={f"{label_info(k)[0]} — {k}":k for k in d["labels"]}
            choice=st.selectbox("Select a category",list(opts),key="attack_select")
            raw=opts[choice];nm,desc=label_info(raw)
            metrics([("Records",f"{d['labels'][raw]:,}"),("Dataset share",f"{d['labels'][raw]*100/max(d['total'],1):.2f}%")])
            st.info(f"**{nm}:** {desc}  \nOriginal dataset label: `{raw}`")
        st.subheader("Train and evaluate the classification model")
        st.caption("The model uses labelled rows, numeric network features and a held-out test split. Scores are genuine results from this run, not pre-filled sample values.")
        if not d["labelcol"]:st.warning("This CSV has no Label column. Counts and charts are available, but accuracy, precision, recall and F1-score cannot be calculated without known labels.")
        elif st.button("Train model and calculate accuracy, precision, recall and F1-score",type="primary"):
            try:
                from sklearn.model_selection import train_test_split
                from sklearn.ensemble import ExtraTreesClassifier
                from sklearn.impute import SimpleImputer
                from sklearn.pipeline import Pipeline
                from sklearn.metrics import accuracy_score,precision_score,recall_score,f1_score,confusion_matrix,classification_report
                X0=[x for x,y in d["model"]];y0=[y for x,y in d["model"]]
                keep=[i for i in range(len(d["features"])) if any(x[i] is not None for x in X0)]
                X=[[x[i] if x[i] is not None else float("nan") for i in keep] for x in X0]
                y=y0
                if len(keep)<2 or len(set(y))<2:raise ValueError("Not enough usable numeric features or categories.")
                cc=Counter(y);eligible={k for k,v in cc.items() if v>=2}
                xy=[(x,z) for x,z in zip(X,y) if z in eligible];X=[a for a,b in xy];y=[b for a,b in xy]
                strat=y if min(Counter(y).values())>=2 else None
                Xtr,Xte,ytr,yte=train_test_split(X,y,test_size=.25,random_state=42,stratify=strat)
                model=Pipeline([("imputer",SimpleImputer(strategy="median")),("classifier",ExtraTreesClassifier(n_estimators=80,max_depth=18,min_samples_leaf=2,class_weight="balanced",random_state=42,n_jobs=-1))])
                with st.spinner("Training and testing model..."):
                    model.fit(Xtr,ytr);pred=model.predict(Xte)
                acc=accuracy_score(yte,pred);pre=precision_score(yte,pred,average="weighted",zero_division=0);rec=recall_score(yte,pred,average="weighted",zero_division=0);f1=f1_score(yte,pred,average="weighted",zero_division=0)
                metrics([("Accuracy",f"{acc*100:.2f}%"),("Precision (weighted)",f"{pre*100:.2f}%"),("Recall (weighted)",f"{rec*100:.2f}%"),("F1-score (weighted)",f"{f1*100:.2f}%")])
                st.success(f"Evaluation completed: {len(Xtr):,} training rows and {len(Xte):,} test rows.")
                labs=sorted(set(yte)|set(pred));cm=confusion_matrix(yte,pred,labels=labs)
                cf=px.imshow(cm,x=[label_info(x)[0] for x in labs],y=[label_info(x)[0] for x in labs],text_auto=True,aspect="auto",title="Confusion matrix",labels={"x":"Predicted","y":"Actual","color":"Records"})
                cf.update_layout(template="plotly_dark",paper_bgcolor="#071426",height=480)
                st.plotly_chart(cf,use_container_width=True)
                rep=classification_report(yte,pred,zero_division=0,output_dict=True)
                per=[]
                for lab in labs:
                    v=rep.get(lab,{})
                    per.append({"Category":label_info(lab)[0],"Original label":lab,"Precision":round(v.get("precision",0),4),"Recall":round(v.get("recall",0),4),"F1-score":round(v.get("f1-score",0),4),"Test records":int(v.get("support",0))})
                st.subheader("Per-attack evaluation")
                st.dataframe(per,use_container_width=True,hide_index=True)
                st.info("These metrics measure known labelled categories in a held-out split. They do not prove detection of genuinely unseen zero-day attacks.")
            except ImportError as e:st.error("scikit-learn is missing or could not load. In VS Code terminal run: .\\.venv\\Scripts\\python.exe -m pip install scikit-learn")
            except Exception as e:st.error(f"Model evaluation failed: {type(e).__name__}: {e}")
        st.subheader("Traffic record table")
        st.caption(f"Showing up to {len(d['preview'])} preview rows. Total dataset count above is exact.")
        st.dataframe(d["preview"],use_container_width=True,height=350,hide_index=True)
    else:st.warning("Put your network CSV inside the project's data folder or upload it above.")

elif page=="Identity & Access Management":
    st.title(page);st.caption("Users, roles, MFA verification and access history.")
    au=audit_data()
    if au:
        h,r,n=au;uc=col(h,"Username","User");rc=col(h,"Role");mc=col(h,"MFA_Verified","MFA Verified")
        users={str(x.get(uc) or "").strip() for x in r} if uc else set()
        roles=Counter(str(x.get(rc) or "Unknown").strip() for x in r) if rc else Counter()
        mfa=Counter(str(x.get(mc) or "Unknown").strip().lower() for x in r) if mc else Counter()
        verified=sum(v for k,v in mfa.items() if k in ("true","yes","1","verified"))
        metrics([("Audit records",len(r)),("Unique users",len(users-{""})),("Roles found",len(roles)),("MFA verified",verified)])
        c1,c2=st.columns(2)
        with c1:
            st.subheader("Role distribution")
            if roles:
                f=px.pie(names=list(roles),values=list(roles.values()),hole=.45);f.update_layout(template="plotly_dark",paper_bgcolor="#071426");st.plotly_chart(f,use_container_width=True)
        with c2:
            st.subheader("MFA verification")
            if mfa:
                f=px.bar(x=list(mfa),y=list(mfa.values()),labels={"x":"MFA status","y":"Records"});f.update_layout(template="plotly_dark",paper_bgcolor="#071426");st.plotly_chart(f,use_container_width=True)
        st.subheader("Identity and access records");st.dataframe(r,use_container_width=True,height=360,hide_index=True)
    else:st.warning("Upload your Zero_Trust_audit_report.csv above.")

elif page=="Zero-Trust Security":
    st.title(page);st.caption("Review access decisions and risk scores from the audit dataset.")
    au=audit_data()
    if au:
        h,r,n=au;dc=col(h,"Decision");riskc=col(h,"Risk Score")
        dec=Counter(str(x.get(dc) or "Unknown").strip().lower() for x in r) if dc else Counter()
        risks=[num(x.get(riskc)) for x in r] if riskc else [];risks=[x for x in risks if x is not None]
        metrics([("Allowed",sum(v for k,v in dec.items() if k=="allow")),("Denied",sum(v for k,v in dec.items() if k=="deny")),("Average risk score",f"{sum(risks)/len(risks):.2f}" if risks else "N/A"),("Total decisions",len(r))])
        if dec:
            f=px.bar(x=list(dec),y=list(dec.values()),color=list(dec),labels={"x":"Decision","y":"Records"},title="Allow / deny decisions");f.update_layout(template="plotly_dark",paper_bgcolor="#071426");st.plotly_chart(f,use_container_width=True)
        if risks:
            f=px.histogram(x=risks,nbins=10,title="Risk score distribution",labels={"x":"Risk score","y":"Records"});f.update_layout(template="plotly_dark",paper_bgcolor="#071426");st.plotly_chart(f,use_container_width=True)
        st.subheader("Access decision table");st.dataframe(r,use_container_width=True,height=350,hide_index=True)
    else:st.warning("Upload your access audit CSV above.")

elif page=="Adaptive Monitoring":
    st.title(page);st.caption("Explore network flow duration, packet counts, traffic rates and packet sizes.")
    if d:
        st.success("Monitoring dataset: "+st.session_state.get("network_name",d["name"]))
        choices=[k for k,v in d["numeric"].items() if v]
        if choices:
            sel=st.selectbox("Choose a network measurement",choices)
            vals=d["numeric"][sel]
            metrics([("Sampled values",f"{len(vals):,}"),("Minimum",f"{min(vals):,.3f}"),("Maximum",f"{max(vals):,.3f}"),("Average",f"{sum(vals)/len(vals):,.3f}")])
            f=px.line(x=list(range(1,len(vals)+1)),y=vals,labels={"x":"Sample record","y":sel},title=f"{sel} across sampled records")
            f.update_layout(template="plotly_dark",paper_bgcolor="#071426",height=420);st.plotly_chart(f,use_container_width=True)
            st.caption("Use the chart toolbar to zoom, pan and reset.")
        st.subheader("Traffic sample");st.dataframe(d["preview"],use_container_width=True,height=350,hide_index=True)
    else:st.warning("Load a network CSV in Zero-Day Intrusion Detection first.")

elif page=="IT-OT Infrastructure Protection":
    st.title(page);st.caption("Review available network and access-control evidence for connected environments.")
    if d:
        metrics([("Network traffic records",f"{d['total']:,}"),("Traffic categories",len(d["labels"])),("Numeric features",len(d["numeric"]))])
        st.subheader("Network traffic categories");st.dataframe(summary_rows(d),use_container_width=True,hide_index=True)
    au=st.session_state.get("audit")
    if au:
        h,r,n=au;dc=col(h,"Decision");dec=Counter(str(x.get(dc) or "").strip().lower() for x in r) if dc else Counter()
        st.subheader("Access-control evidence")
        metrics([("Audit records",len(r)),("Allowed",sum(v for k,v in dec.items() if k=="allow")),("Denied",sum(v for k,v in dec.items() if k=="deny"))])
        st.dataframe(r,use_container_width=True,height=300,hide_index=True)
    st.info("These files demonstrate network-traffic analysis and access auditing. They do not prove testing on physical OT devices.")

st.divider()
st.caption("ResiNet-IDAM | Dataset-driven security analytics | "+datetime.now().strftime("%d %b %Y, %I:%M %p"))
