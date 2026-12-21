"""Run public interoperability fixtures against the fork's actual shared library."""
import ctypes as C
from pathlib import Path
import sys

DATA = Path(__file__).resolve().parent
P = C.c_void_p
N = C.c_size_t
U = C.c_uint
I = C.c_int


def records(name):
    for line in (DATA / name).read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            yield line.split("|")


def bind(lib, name, *types):
    f = getattr(lib, name)
    f.argtypes = types
    f.restype = I
    return f


def run(lib):
    init = bind(lib, "crypto_ozmst270_alg1_init", P, P, N, P, N, I)
    enc = bind(lib, "crypto_ozmst270_alg1_encrypt", P, P, P)
    dec = bind(lib, "crypto_ozmst270_alg1_decrypt", P, P, P)
    cbc = bind(lib, "crypto_ozmst270_alg1_cbc", P, P, P, N, P, I)
    clear = lib.crypto_ozmst270_alg1_clear
    clear.argtypes = [P]
    clear.restype = None
    # Native state is allocated with ample aligned storage for this tested ABI.
    ctx = C.create_string_buffer(4096)
    total = 0
    for schedule, mode, key, functional, iv, plain, expected in records("ozmst270-alg1.vec"):
        key, functional, iv, plain, expected = map(bytes.fromhex, (key,functional,iv,plain,expected))
        assert init(ctx,key,len(key),functional,len(functional),1 if schedule=="ANNEX-A" else 2)==1
        out=C.create_string_buffer(len(plain))
        recovered=C.create_string_buffer(len(plain))
        if mode=="ECB":
            for i in range(0,len(plain),32):
                assert enc(ctx,plain[i:i+32],C.byref(out,i))==1
                assert dec(ctx,out.raw[i:i+32],C.byref(recovered,i))==1
        else:
            assert cbc(ctx,plain,out,len(plain),iv,1)==1
            assert cbc(ctx,out,recovered,len(plain),iv,0)==1
        assert out.raw==expected,(schedule,mode,total)
        assert recovered.raw==plain
        clear(ctx)
        total+=1
    assert init(ctx,bytes(32),32,bytes(32),32,1)==0
    HASH=C.CFUNCTYPE(I,P,N,P,N,P,P)
    REFRESH=C.CFUNCTYPE(I,P,N,P,N,P,N,P,P)
    prepare=bind(lib,"crypto_ozmst270_alg1_prepare_keys",P,P,N,HASH,P)
    refresh=bind(lib,"crypto_ozmst270_alg1_refresh_keys",P,P,N,REFRESH,P)
    original=bytes(range(32))
    functional=bytes(reversed(range(32)))
    refreshed=bytes([0x55])*32
    @HASH
    def initial(data,length,out,capacity,written,arg):
        assert C.string_at(data,length)==original and capacity==32
        C.memmove(out,functional,32)
        C.cast(written,C.POINTER(N))[0]=32
        return 1
    @REFRESH
    def next_key(key,key_len,data,length,out,capacity,written,arg):
        assert C.string_at(key,key_len)==original
        assert C.string_at(data,length)==functional and capacity==32
        C.memmove(out,refreshed,32)
        C.cast(written,C.POINTER(N))[0]=32
        return 1
    prepared=C.create_string_buffer(64)
    assert prepare(prepared,original,32,initial,None)==1
    assert prepared.raw==original+functional
    assert refresh(prepared,prepared,64,next_key,None)==1
    assert prepared.raw==original+refreshed
    print("270 algorithm 1 cases:",total)

    cipher=bind(lib,"crypto_ozmst270_alg3_crypt",U,P,P,N,P,N,P,N,P,N,I)
    total=0
    for mode,k,t,iv,m,e in records("ozmst270-modes.vec"):
        k,t,iv,m,e=map(bytes.fromhex,(k,t,iv,m,e))
        out=C.create_string_buffer(len(m))
        n=2 if mode=="GAMMA" else 3
        assert cipher(n,out,m,len(m),k,len(k),t,len(t),iv,len(iv),1)==1
        assert out.raw==e,(mode,total)
        assert cipher(n,out,out,len(m),k,len(k),t,len(t),iv,len(iv),0)==1
        assert out.raw==m
        total+=1
    table=bytes.fromhex("0c0605020b00090d030e070a0f040108090b0c000306070504080e0f010a020d080f060b01090c050d03070a000e0204030e05090608000d0a0b070c02010f040e090b02050f0701000d0c060a0403080d080e0c0703090a01050204060f000b0c090f0e0801030a0207040d06000b0504020f05090100080e030b0c0d070a06")
    table=b"".join(table[i:i+16] for i in range(112,-1,-16))
    key=bytes(range(32))
    block=bytes.fromhex("1032547698badcfe")
    out=C.create_string_buffer(8)
    assert cipher(1,out,block,8,key,32,table,128,None,0,1)==1
    assert out.raw.hex()=="51613f881b9c196f"
    assert cipher(1,out,out,8,key,32,table,128,None,0,0)==1 and out.raw==block
    assert cipher(1,out,block,7,key,32,table,128,None,0,1)==0
    assert cipher(2,out,block,8,key,32,bytes([16])*128,128,block,8,1)==0
    print("270 algorithm 3 mode and ECB cases:",total+1)

    mac=bind(lib,"crypto_ozmst270_alg3_mac",P,N,U,P,N,P,N,P,N)
    total=0
    for name in ("ozmst270-mac-widths.vec","ozmst270-mac32.vec"):
        for row in records(name):
            if len(row)==4:
                key,table,msg,expected=row
                bits=32
            else:
                key,table,bits,msg,expected=row
                bits=int(bits)
            key,table,msg,expected=map(bytes.fromhex,(key,table,msg,expected))
            out=C.create_string_buffer(len(expected))
            assert mac(out,len(expected),bits,msg,len(msg),key,32,table,128)==1
            assert out.raw==expected,(bits,total)
            total+=1
    assert mac(out,len(expected),32,bytes(8),8,key,32,table,128)==0
    print("270 algorithm 3 MAC cases:",total)

    aes=bind(lib,"crypto_ozmst270_alg2_crypt",U,P,P,N,P,N,P,N,I)
    plain=bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    iv=bytes(range(16))
    cases=[
        ("2b7e151628aed2a6abf7158809cf4f3c","3ad77bb40d7a3660a89ecaf32466ef97","7649abac8119b246cee98e9b12e9197d","3b3fd92eb72dad20333449f8e83cfb4a"),
        ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b","bd334f1d6e45f25ff712a214571fa5cc","4f021db243bc633d7178183a9fa071e8","cdc80d6fddf18cab34c25909c99a4174"),
        ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4","f3eed1bdb5d2a03c064b5a7e3db181f8","f58c4c04d6e5f1ba779eabfb5f7bfbd6","dc7e84bfda79164b7ecd8486985d3860"),
    ]
    for row in cases:
        key=bytes.fromhex(row[0])
        for mode,expected in enumerate(row[1:],1):
            out=C.create_string_buffer(16)
            v=None if mode==1 else iv
            vn=0 if mode==1 else 16
            assert aes(mode,out,plain,16,key,len(key),v,vn,1)==1
            assert out.raw.hex()==expected,(len(key),mode,out.raw.hex())
            assert aes(mode,out,out,16,key,len(key),v,vn,0)==1 and out.raw==plain
    for mode,key,iv,msg,expected in records("ozmst270-aes-multiblock.vec"):
        mode=int(mode)
        key,iv,msg,expected=map(bytes.fromhex,(key,iv,msg,expected))
        out=C.create_string_buffer(len(msg))
        assert aes(mode,out,msg,len(msg),key,len(key),iv or None,len(iv),1)==1
        assert out.raw==expected
        assert aes(mode,out,out,len(msg),key,len(key),iv or None,len(iv),0)==1
        assert out.raw==msg
        if mode==3:
            short=msg[:-7]
            out=C.create_string_buffer(len(short))
            assert aes(mode,out,short,len(short),key,len(key),iv,len(iv),1)==1
            assert out.raw==expected[:-7]
    print("270 algorithm 2 AES: 9 SP800-38A first-block + 9 four-block references, inverses and partial CFB")

    digest=bind(lib,"crypto_ozmst285_alg1_256_ex",P,N,P,P,I,P)
    checked=bind(lib,"crypto_ozmst285_alg1_256_checked",P,N,P,N,P,N,P)
    total=0
    for fname in ("ozmst285-r-source.vec","ozmst285-alg1-explicit.vec","ozmst285-checked-digest.vec"):
        for row in records(fname):
            if len(row)==4:
                mode="ANNEX-FIRST"; key,table,msg,expected=row
            else:
                mode,key,table,msg,expected=row
            key,table,msg,expected=map(bytes.fromhex,(key,table,msg,expected))
            out=C.create_string_buffer(32)
            if mode=="F":
                assert checked(msg,len(msg),key,len(key),table,len(table),out)==1
            else:
                assert digest(msg,len(msg),key,table,1 if mode=="ANNEX-FIRST" else 2,out)==1
            assert out.raw==expected,(fname,total)
            total+=1
    print("285 algorithm 1 digest cases:",total)

    transform=bind(lib,"crypto_ozmst285_alg1_128_transform",P,N,P,N,P,N,P,N,P,N)
    total=0
    for _,state,block,round_key,key,expected in records("ozmst285-128-kernel.vec"):
        state,block,round_key,key,expected=map(bytes.fromhex,(state,block,round_key,key,expected))
        out=C.create_string_buffer(32)
        assert transform(state,16,block,16,round_key,16,key,16,out,32)==1
        assert out.raw==expected
        total+=1
    print("285 algorithm 1 128-bit raw transform cases:",total)
    framed=bind(lib,"crypto_ozmst285_alg1_128_digest_framed",P,N,P,N,P,N,P,N)
    total=0
    for _,key,message,trailers,expected in records("ozmst285-128-framed.vec"):
        key,message,trailers,expected=map(bytes.fromhex,(key,message,trailers,expected))
        result=C.create_string_buffer(16)
        assert framed(message,len(message),trailers,len(trailers),key,len(key),result,16)==1
        assert result.raw==expected
        alias=C.create_string_buffer(trailers,len(trailers))
        assert framed(message,len(message),alias,len(alias),key,16,alias,len(alias))==1
        assert alias.raw[:16]==expected
        total+=1
    assert total==96
    for length in (0,16,31,33,63,65):
        assert framed(None,0,bytes(length),length,key,16,result,16)==0
        assert result.raw==bytes(16)
    print("285 algorithm 1 explicit framing cases:",total)


    check=bind(lib,"crypto_ozmst285_alg1_key_check",P,N,U,P)
    CALLBACK=C.CFUNCTYPE(I,P,P,N)
    gen=bind(lib,"crypto_ozmst285_alg1_key_generate",U,N,CALLBACK,P,P,N,P)
    total=0
    for row in records("ozmst285-functional-keys.vec"):
        if row[0]=="V":
            _,bits,key,r,left,right,expected=row
            key=bytes.fromhex(key)
            report=(U*3)()
            assert check(key,len(key),int(bits),report)==int(expected)
            assert list(report)==list(map(int,(r,left,right)))
        else:
            _,bits,a,b,c,key,attempts=row
            candidates=iter(map(bytes.fromhex,(a,b,c)))
            @CALLBACK
            def rng(_,out,length):
                v=next(candidates)
                assert len(v)==length
                C.memmove(out,v,length)
                return 1
            key=bytes.fromhex(key)
            out=C.create_string_buffer(len(key))
            accepted=N()
            assert gen(int(bits),3,rng,None,out,len(key),C.byref(accepted))==1
            assert accepted.value==int(attempts) and out.raw==key
        total+=1
    print("285 functional key-policy cases:",total)


if __name__=="__main__":
    run(C.CDLL(str(Path(sys.argv[1]).resolve())))
