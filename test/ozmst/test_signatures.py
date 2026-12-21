"""Test the static-backend Ozmst 286 companion against public fixtures."""
import ctypes as C
from pathlib import Path
import sys

DATA=Path(__file__).resolve().parent
P=C.c_void_p
N=C.c_size_t
U=C.c_uint
I=C.c_int
HASH=C.CFUNCTYPE(I,P,N,P,P)
RNG=C.CFUNCTYPE(I,P,N,P)
PROGRESS=C.CFUNCTYPE(I,U,U,P)


def rows(name):
    return [x.split("|") for x in (DATA/name).read_text(encoding="utf-8").splitlines()
            if x and not x.startswith("#")]


def integer(x):
    return int(x,16)


def be(x,n=32):
    if isinstance(x,str):
        x=integer(x)
    return x.to_bytes(n,"big")


def bind(lib,name,restype,*args):
    f=getattr(lib,"crypto_ozmst286_"+name)
    f.restype=restype
    f.argtypes=args
    return f


def alg1(lib):
    new=bind(lib,"alg1_domain_new",P,P,N,P,P,P)
    free=bind(lib,"alg1_domain_free",None,P)
    public=bind(lib,"alg1_public",I,P,P,P,P,N)
    keypair=bind(lib,"alg1_keypair",I,P,P,P,N)
    raw=bind(lib,"alg1_sign_nonce",I,P,P,P,P,P,P,P,N,P,N)
    sign=bind(lib,"alg1_sign",I,P,P,P,P,HASH,P,U,P,P,N,P,N)
    verify=bind(lib,"alg1_verify",I,P,P,P,N,P,N,P,P,N)
    records=rows("ozmst286-alg1.vec")
    _,p,q,r,g=records[0]
    w=(integer(p).bit_length()+7)//8
    domain=new(be(p,w),w,be(q),be(r),be(g,w))
    assert domain
    total=0
    try:
        keys=C.create_string_buffer(64)
        public_key=C.create_string_buffer(2*w)
        checked=C.create_string_buffer(2*w)
        assert keypair(domain,keys,public_key,len(public_key))==1
        assert public(domain,keys.raw[:32],keys.raw[32:],checked,len(checked))==1
        assert checked.raw==public_key.raw
        for _,m,x,u,k,control,y,z,sigr,sigs,y1 in records[1:]:
            pub=C.create_string_buffer(2*w)
            expected_pub=be(y,w)+be(z,w)
            expected_sig=be(sigr,w)+be(sigs)
            expected_session=None if y1=="-" else be(y1,w)
            ctrl=None if control=="-" else be(control)
            session=None if ctrl is None else C.create_string_buffer(w)
            session_len=0 if ctrl is None else w
            sig=C.create_string_buffer(w+32)
            assert public(domain,be(x),be(u),pub,len(pub))==1
            assert pub.raw==expected_pub
            rc=raw(domain,be(m),be(x),be(u),be(k,w),ctrl,sig,len(sig),session,session_len)
            assert rc==1,(total,rc)
            assert sig.raw==expected_sig
            if session is not None: assert session.raw==expected_session
            assert verify(domain,be(m),pub,len(pub),sig,len(sig),ctrl,session,session_len)==1
            altered=be(integer(m)^1)
            assert verify(domain,altered,pub,len(pub),sig,len(sig),ctrl,session,session_len)==0
            assert verify(domain,be(m),pub,len(pub),bytes(len(sig)),len(sig),ctrl,session,session_len)==0
            # Independent nonce callback oracle for the initial unreduced integer.
            expected_hash=(integer(m)*integer(r)+1)*integer(x)+integer(m)
            calls=[]
            @HASH
            def callback(data,n,out,arg):
                value=int.from_bytes(C.string_at(data,n),"big")
                calls.append(value)
                C.memmove(out,be(k),32)
                return 1
            assert sign(domain,be(m),be(x),be(u),callback,None,10,ctrl,sig,len(sig),session,session_len)==1
            assert calls==[expected_hash] and sig.raw==expected_sig
            if session is not None: assert session.raw==expected_session
            total+=1
    finally:
        free(domain)
    print("286 algorithm 1 raw/hash-callback/public/verify cases:",total)


def generation(lib):
    generate=bind(lib,"alg1_generate",I,I,I,I,U,U,U,RNG,P,PROGRESS,P,P,N,P,P)
    for name in ("ozmst286-domain-entropy-256-255.vec","ozmst286-domain-entropy-1024-256.vec"):
        table=rows(name)
        _,pb,qb,policy,candidates,draws=table[0]
        pb,qb,candidates,draws=map(int,(pb,qb,candidates,draws))
        w=(pb+7)//8
        _,p,q,r,g,h,c=table[1]
        expected=be(p,w)+be(q)+be(r)+be(g,w)+be(h,w)+be(c,w)
        trace=iter(table[2:])
        calls=[]
        @RNG
        def replay(out,length,_):
            _,upper,value=next(trace)
            required=max(1,((integer(upper)-1).bit_length()+7)//8)
            if length!=required: return 0
            C.memmove(out,be(value,length),length)
            calls.append(length)
            return 1
        out=C.create_string_buffer(len(expected))
        nc=U(); nd=U()
        @PROGRESS
        def progress(c,d,_):
            return 1
        rc=generate(pb,qb,1 if policy.startswith("software") else 2,65536,2048,
                    1048576,replay,None,progress,None,out,len(out),C.byref(nc),C.byref(nd))
        assert rc==0,(name,rc,len(calls))
        assert out.raw==expected and len(calls)==draws and nc.value==candidates and nd.value==draws
        print("286 domain generation replay:",pb,qb,"draws",draws)


def add(Pt,Qt,p,a):
    if Pt is None:return Qt
    if Qt is None:return Pt
    x,y=Pt; u,v=Qt
    if x==u and (y+v)%p==0:return None
    m=(3*x*x+a)*pow(2*y,-1,p)%p if Pt==Qt else (v-y)*pow(u-x,-1,p)%p
    z=(m*m-x-u)%p
    return z,(m*(x-z)-y)%p


def mul(k,pt,p,a):
    out=None
    while k:
        if k&1:out=add(out,pt,p,a)
        pt=add(pt,pt,p,a)
        k//=2
    return out


def verify_python(r,s,e,q,point,g,p,a):
    e=e%q or 1
    v=pow(e,-1,q)
    result=add(mul(s*v%q,g,p,a),mul(-r*v%q,point,p,a),p,a)
    return result is not None and result[0]%q==r


def alg2(lib):
    new=bind(lib,"alg2_domain_new",P,P,P,P,P,U,P,P)
    free=bind(lib,"alg2_domain_free",None,P)
    public=bind(lib,"alg2_public",I,P,P,P)
    keypair=bind(lib,"alg2_keypair",I,P,P,P)
    sign=bind(lib,"alg2_sign",I,P,P,P,P)
    verify=bind(lib,"alg2_verify",I,P,P,P,P)
    count=0
    for name,valid,p,a,b,q,h,gx,gy in rows("ozmst286-domain-admissibility.vec"):
        p,a,b,q,h,gx,gy=map(integer,(p,a,b,q,h,gx,gy))
        d=new(be(p),be(a),be(b),be(q),h,be(gx),be(gy))
        assert bool(d)==bool(int(valid)),name
        if not d: continue
        try:
            key=C.create_string_buffer(32)
            pub=C.create_string_buffer(64)
            checked=C.create_string_buffer(64)
            assert keypair(d,key,pub)==1
            assert public(d,key,checked)==1 and checked.raw==pub.raw
            if name=="ANNEX-B":
                priv=be("7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28")
                digest=be("2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5")
                sig=be("41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493")+be("1456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40")
                expected=be("7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B")+be("26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA")
                pub=C.create_string_buffer(64)
                assert public(d,priv,pub)==1 and pub.raw==expected
                assert verify(d,digest,pub,sig)==1
            for x in (1,2,q-1):
                point=mul(x,(gx,gy),p,a)
                pub=C.create_string_buffer(64)
                assert public(d,be(x),pub)==1
                assert pub.raw==be(point[0])+be(point[1])
                for e in (0,1,q-1,q,q+1,2**256-1):
                    sig=C.create_string_buffer(64)
                    assert sign(d,be(e),be(x),sig)==1
                    r,s=int.from_bytes(sig.raw[:32],"big"),int.from_bytes(sig.raw[32:],"big")
                    assert 0<r<q and 0<s<q
                    assert verify_python(r,s,e,q,point,(gx,gy),p,a)
                    assert verify(d,be(e),pub,sig)==1
                    for bad in (bytes(32)+sig.raw[32:],sig.raw[:32]+bytes(32),be(q)+sig.raw[32:],sig.raw[:32]+be(q)):
                        assert verify(d,be(e),pub,bad)==0
                    count+=1
            sig=C.create_string_buffer(b"x"*64,64)
            assert sign(d,be(1),bytes(32),sig)==0 and sig.raw==bytes(64)
        finally:
            free(d)
    print("286 algorithm 2 generated signatures independently verified:",count)


if __name__=="__main__":
    lib=C.CDLL(str(Path(sys.argv[1]).resolve()))
    alg1(lib)
    generation(lib)
    alg2(lib)
