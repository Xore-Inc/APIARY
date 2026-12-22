"""Harmless files for evidence_check.py, assembled here byte by byte (#4740).

No third-party binaries: the PE imports a few Windows functions and returns 0,
the ELF files exit at once. They are parsed, never run.
"""

import base64
import struct
import zlib

# One line per function in the PE, so a capability can be told from its neighbour.
FUNCTIONS = [
    [("KERNEL32.dll", "CreateMutexA"), ("KERNEL32.dll", "GetTickCount")],
    [("ADVAPI32.dll", "RegOpenKeyExA"), ("ADVAPI32.dll", "RegSetValueExA")],
    [("KERNEL32.dll", "GetComputerNameA"), ("ADVAPI32.dll", "GetUserNameA")],
    [("KERNEL32.dll", "GetComputerNameA"), ("KERNEL32.dll", "WriteFile")],
]
# More than server.py's MAX_STRINGS_PER_CATEGORY, so the total has to survive
# the clipping.
STRING_COUNT = 260
IMAGE_BASE = 0x140000000
TEXT_RVA, DATA_RVA = 0x1000, 0x3000


def _imports() -> tuple[bytearray, dict]:
    by_dll: dict = {}
    for function in FUNCTIONS:
        for dll, name in function:
            names = by_dll.setdefault(dll, [])
            if name not in names:
                names.append(name)
    data = bytearray(20 * (len(by_dll) + 1))
    slots = {}
    for index, (dll, names) in enumerate(by_dll.items()):
        hints = []
        for name in names:
            hints.append(len(data))
            data += b"\0\0" + name.encode() + b"\0"
            data += bytes(len(data) % 2)
        dll_name = len(data)
        data += dll.encode() + b"\0"
        data += bytes(-len(data) % 8)
        tables = []
        for _ in ("lookup table", "address table"):
            tables.append(DATA_RVA + len(data))
            for name, hint in zip(names, hints, strict=True):
                slots[dll, name] = DATA_RVA + len(data)
                data += struct.pack("<Q", DATA_RVA + hint)
            data += bytes(8)
        struct.pack_into(
            "<IIIII", data, 20 * index, tables[0], 0, 0, DATA_RVA + dll_name, tables[1]
        )
    return data, slots


def pe() -> bytes:
    data, slots = _imports()
    first_string = DATA_RVA + len(data)
    for i in range(STRING_COUNT):
        data += b"APIARY fixture string %03d\0" % i

    code = bytearray()
    starts = []
    for function in FUNCTIONS:
        code += b"\xcc" * (-len(code) % 16)
        starts.append(len(code))
        code += b"\x48\x83\xec\x48"  # sub rsp, 48h
        for key in function:
            code += b"\x48\x31\xc9\x48\x31\xd2"  # xor rcx, rcx; xor rdx, rdx
            code += b"\xff\x15" + struct.pack("<i", slots[key] - (TEXT_RVA + len(code) + 6))
        code += b"\x31\xc0\x48\x83\xc4\x48\xc3"  # xor eax, eax; add rsp, 48h; ret
    code += b"\xcc" * (-len(code) % 16)
    entry = TEXT_RVA + len(code)
    code += b"\x48\x83\xec\x28"
    for start in starts:
        code += b"\xe8" + struct.pack("<i", TEXT_RVA + start - (TEXT_RVA + len(code) + 5))
    code += b"\x48\x8d\x0d" + struct.pack("<i", first_string - (TEXT_RVA + len(code) + 7))
    code += b"\x31\xc0\x48\x83\xc4\x28\xc3"

    text = bytes(code) + bytes(-len(code) % 0x200)
    raw_data = bytes(data) + bytes(-len(data) % 0x200)
    head = bytearray(0x200)
    head[:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x80)
    head[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", head, 0x84, 0x8664, 2, 1700000000, 0, 0, 240, 0x22)
    optional = 0x98
    struct.pack_into(
        "<HBBIIIII", head, optional, 0x20B, 14, 0, len(text), len(raw_data), 0, entry, TEXT_RVA
    )
    struct.pack_into(
        "<QIIHHHHHHIIIIHHQQQQII", head, optional + 24, IMAGE_BASE, 0x1000, 0x200, 6, 0, 0, 0, 6, 0,
        0, 0x6000, 0x200, 0, 3, 0x8100, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )  # fmt: skip
    struct.pack_into("<II", head, optional + 120, DATA_RVA, 20 * 3)
    for i, (name, size, rva, raw, offset, flags) in enumerate(
        [
            (b".text", len(code), TEXT_RVA, len(text), 0x200, 0x60000020),
            (b".data", len(data), DATA_RVA, len(raw_data), 0x200 + len(text), 0xC0000040),
        ]
    ):
        struct.pack_into(
            "<8sIIIIIIHHI", head, optional + 240 + 40 * i,
            name, size, rva, raw, offset, 0, 0, 0, 0, flags,
        )  # fmt: skip
    return bytes(head) + text + raw_data


def elf(machine: int, order: str, code: bytes) -> bytes:
    """A static ELF64 (x86-64) or ELF32 (anything else) with one code segment."""
    is64 = machine == 62
    head_size, segment_size = (64, 56) if is64 else (52, 32)
    size = head_size + segment_size + len(code)
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1 if order == "<" else 2, 1]) + bytes(9)
    base = 0x400000
    start = base + head_size + segment_size
    word = "Q" if is64 else "I"
    head = ident + struct.pack(
        f"{order}HHI{word}{word}{word}IHHHHHH",
        2, machine, 1, start, head_size, 0, 0, head_size, segment_size, 1, 0, 0, 0,
    )  # fmt: skip
    if is64:
        segment = struct.pack(order + "IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000)
    else:
        segment = struct.pack(order + "IIIIIIII", 1, 0, base, base, size, size, 5, 0x1000)
    return head + segment + code


# Certificate tables made once with osslsigncode 2.9 for pe() above, with
# self-signed certificates under one name and throwaway keys that were never
# stored. NESTED carries a second signature by a second certificate.
# If pe() changes, these no longer match it and have to be made again.
SIGNED_ONCE = base64.b85decode(
    "Fa`hs00II4FoFgj1_>&LNQU<f0S5x0f(8&Uf(8r%0Rb@&FbxI?V1`HmWdj5P0R;dsc?JqA1_1;Cf;R#I1fXj$X)rVf3M"
    "&Qy1Ob9K0s#*&CIbQofS@3v9)KJGJODfZJOEDsVgPdhZvbonWdL*lWdJ?^J^(&2F)$4V31Egu0c8UO0s#d81R#WrSwWt"
    "9H!33}XDcF^%5|I6f_SJL0ed>0JM1i@jQ^m518y*a18OjW0#cv@0s#U76gLYq_$0H!!2e=o-<I{z-GLd)w=fL`2`Yw2h"
    "W8Bt0Sg5HFgY<HFdqg3RRjYJ7(q};K~h;DW@&hIb#i4OaCKsAX>(|0axoMz5(WcR1PTlbK~PCSQduB$Wpi{eAQufXHZd"
    "|XGBGkWFflP&7!NWrGBz<WGB`0ZH83$TS}-{=Aut~X162eA3>ZOBNkLLsAZBTJbairNAaHeJY-w|7WpXhTFcJm>RRjtQ"
    "3qepxK~h;DbY*jNFoFRhFbxI?Duzgg_YDC70R;d9f&mWzFoFRJ0)hbn0MEyB6Y2P+%H1f86#W=qGC`~g8>RHJJAluP-R"
    "{sP8y)-5o0&I1VCcRNLL92kgBX=$NK|?$O7uUtE80~LT>kC)vPL#-@Lav{3!#Ps_E7hg+*KDL0pZ?dQnXyX@a3=mH`gW"
    "2cA2KM5+tS9;jvC?O$A<A<r%%;t;ax$%jk5cmG-QS3+RdC<*Oh{ce}aY&N)<JWnfJj{?wCMQ%~20p(bB%rjk?#V1Tv>t"
    "Q--LymWFNSK1VFp8$D~D>#7U`@<NzU`xidh<abbp-NTpL7609Ig@kY<w~k!iS;lkJm|mZp|)%C*Y(D2qg1>gqUKS^-aY"
    "+`o17iv%>n}f00E<DFlI0v1_M<c4g?ki6u!CDO$MhKpyDRZ?AiX>{mZ*FDli`g163U(1Q;+DfE2#D)lCMc8KB}O&g|L#"
    "+WpJBG%7F;1_M<c69EDL1O+ey0RjIo69xlS9VG+|FbW0;D+U1t1qTBIFbxI?Duzgg_YDC73k3iJf&l>ltF8(Fn3WQQap"
    "9Yy{T+Rq!dDf!4<xzOQC;1D)O|FjChYvgQ&6DbgK0<zBrT@aIfOjZLc4_8f}XS{0)$odFx`aI5It<jxJfVv{c%#Zt6g("
    "{rsd2QU#<2>!0h&R>h>Wvib~!If+dL<BIe%8vC)k42%?`2swjjEq%0!vF}uQby7um)Gq%r>7u^^FfCtPNFkV(fGqU4#f"
    "RIa_{eC%K(7V{CGIY5Ea!vO(ugl8;1aJCYyArUMaB;OMxrtT!wN4P~V?*3}9xY8fMn$4N)@F@yTZMytjAS4I>}g76m9a"
    "_6?(Uv<iz^#;h(e4mKdl97(+l8#kV(ezF@gdIFoFUD0s#RqQ7}0%Aut~X162eA3>ZOBNkLLsAZBTJbairNAaHeJY-w|7"
    "WpXhTFcJm>RRjtQ3qepxK~h;DbY*jN0u(n3Gx#L4!odGxWZ#zc(A|L<%eOEM1_@w>NC9O71OfpC0HA@0Fc}63Duzgg_Y"
    "DCF12GH+3M&Qy1Ob9K0s#at90mz0hDe6@4FL%SF%K6FGBz<XGBPnTH83$TS}+_23M&Qy1Ob9K0s#v#4loP`3M&Qy1Ob9"
    "K0s$2;F9r!JhDe6@4FL%RF(L#YfT}JCqFt0{6zRClu2*x3aMhjpj2N6-iPDdB>>lk}FbxI?Duzgg_YDC70R;dAf&l=|Z"
    "e~gosBec2VL3K8E&?3_u<GHjS}lh|_g5tbOD!!!#*A)o5+LRN3EMkx);GsJ;-nVG6bdm~vYz7kX1%6Q2r{ji_1z;rm@x"
    "CB1sPHe51bv3XcrL?x<|z7;XIt9PoSF&RbsEp7xKbFgeHatO^8?7#MLg<MFmX5@wRc#cW}<k*@RG<Xl5^we7K#K?iI?)"
    "S9cSWyC-u%j(&%@BPN)wcKuL0Kj85ta_lu3{N8%a3{O`~thORJlkCcsVdb-mCgB-7(=B~rmAG;~6N6HMYl>^p*$VJ2(g"
    "<*dFzgoZi^3!ipKl;;Nj*w}+CD~J`!4FQyMd>vi@fjv00000"
)
SIGNED_NESTED = base64.b85decode(
    "fD8Zt00II4FoFzi1_>&LNQU<f0S5x0f(%|Tf(%*$0Rb@&FbxI?V1`HmWdj5P0R;dsc?JqA1_1;Cf;R#I1fXj$X)rVf3M"
    "&Qy1Ob9K0s#*&CIbQofS@3v9)KJGJODfZJOEDsVgPdhZvbonWdL*lWdJ?^J^(&2F)$4V31Egu0c8UO0s#d81R#WrSwWt"
    "9H!33}XDcF^%5|I6f_SJL0ed>0JM1i@jQ^m518y*a18OjW0#cv@0s#U76gLYq_$0H!!2e=o-<I{z-GLd)w=fL`2`Yw2h"
    "W8Bt0Sg5HFgY<HFdqg3RRjYJ7(q};K~h;DW@&hIb#i4OaCKsAX>(|0axoMz5(WcR1PTlbK~PCSQduB$Wpi{eAQufXHZd"
    "|XGBGkWFflP&7!NWrGBz<WGB`0ZH83$TS}-{=Aut~X162eA3>ZOBNkLLsAZBTJbairNAaHeJY-w|7WpXhTFcJm>RRjtQ"
    "3qepxK~h;DbY*jNFoFRhFbxI?Duzgg_YDC70R;d9f&mWzFoFRJ0)hbn0MEyB6Y2P+%H1f86#W=qGC`~g8>RHJJAluP-R"
    "{sP8y)-5o0&I1VCcRNLL92kgBX=$NK|?$O7uUtE80~LT>kC)vPL#-@Lav{3!#Ps_E7hg+*KDL0pZ?dQnXyX@a3=mH`gW"
    "2cA2KM5+tS9;jvC?O$A<A<r%%;t;ax$%jk5cmG-QS3+RdC<*Oh{ce}aY&N)<JWnfJj{?wCMQ%~20p(bB%rjk?#V1Tv>t"
    "Q--LymWFNSK1VFp8$D~D>#7U`@<NzU`xidh<abbp-NTpL7609Ig@kY<w~k!iS;lkJm|mZp|)%C*Y(D2qg1>gqUKS^-aY"
    "+`o17iv%>n}f00E<DFlI0v1_M<c4g?ki6u!CDO$MhKpyDRZ?AiX>{mZ*FDli`g163U(1Q;+DfE2#D)lCMc8KB}O&g|L#"
    "+WpJBG%7F;1_M<c69EDL1O+ey0RjIo69xlS9VG+|FbW0;D+U1t1qTBIFbxI?Duzgg_YDC73k3iJf&l>ltF8(Fn3WQQap"
    "9Yy{T+Rq!dDf!4<xzOQC;1D)O|FjChYvgQ&6DbgK0<zBrT@aIfOjZLc4_8f}XS{0)$odFx`aI5It<jxJfVv{c%#Zt6g("
    "{rsd2QU#<2>!0h&R>h>Wvib~!If+dL<BIe%8vC)k42%?`2swjjEq%0!vF}uQby7um)Gq%r>7u^^FfCtPNFkV(fGqU4#f"
    "RIa_{eC%K(7V{CGIY5Ea!vO(ugl8;1aJCYyArUMaB;OMxrtT!wN4P~V?*3}9xY8fMn$4N)@F@yTZMytjAS4I>}g76m9a"
    "_6?(Uv<iz^#;h(e4mKdl97(+l8#kV(ezF@gwHFoFnC0s#RqQ7}0%Aut~X162eA3>ZOBNkLLsAZBTJbairNAaHeJY-w|7"
    "WpXhTFcJm>RRjtQ3qepxK~h;DbY*jN0u(n3Gx#L4!odGxWZ#zc(A|L<%eOEM1_@w>NC9O71OfpC0HA@0Fc}63Duzgg_Y"
    "DCF12GH+3M&Qy1Ob9K0s#at90mz0hDe6@4FL%SF%K6FGBz<XGBPnTH83$TS}+_23M&Qy1Ob9K0s#v#4loP`3M&Qy1Ob9"
    "K0s$2;F9r!JhDe6@4FL%RF(L#YfT}JCqFt0{6zRClu2*x3aMhjpj2N6-iPDdB>>lk}FbxI?Duzgg_YDC70R;dAf&l=|Z"
    "e~gosBec2VL3K8E&?3_u<GHjS}lh|_g5tbOD!!!#*A)o5+LRN3EMkx);GsJ;-nVG6bdm~vYz7kX1%6Q2r{ji_1z;rm@x"
    "CB1sPHe51bv3XcrL?x<|z7;XIt9PoSF&RbsEp7xKbFgeHatO^8?7#MLg<MFmX5@wRc#cW}<k*@RG<Xl5^we7K#K?iI?)"
    "S9cSWyC-u%j(&%@BPN)wcKuL0Kj85ta_lu3{N8%a3{O`~thORJlkCcsVdb-mCgB-7(=B~rmAG;~6N6HMYl>^p*$VJ2(g"
    "<*dFzgoZi^3!ipKl;;Nj*w}+CD~J`!4FQyMd>vi@flmf(A-3f(Awg3M&Qy1Ob9K0t5juf(AA)f(9}M2`Yw2hW8Bt2Lhm"
    "i1|u+n1|I?e0Wl9S4F(BdhDZTr0|WvA1pqL41_~<%0R#bpHv$0!pldK`Ff;}VD+U1s0fILI0S_=H0|Eztpdg|ifE)lk0"
    "6YLZ08ap70CNCu0Bitd0CWIl06qXd06s7=FbxI?V1`HmWdj5P0R;dAAcTxrL7sXyDkCIkD<YZ7b(_?Jc&Ho!dpe#w>@1"
    "^<|Db{cZZLuaYA}KVQlJ9@0RjRPN=)saRZyczDd+E~wTeUV?(d%9FbxI?Duzgg_YDC73k3i$IWZwH9|i+e1Op5hK~PCS"
    "QduBoX?S#Xa%CWJbz*F3b7*C9F%&Qo1_M<D3JeQDP)R{jSs-*}b968u7Y#BtF)}hTF)}qUF)>;g4>B<_HZd_WI59FcFf"
    "lP&FgY<HFdqg3RRjYJ7(q};K~h;DW@&hIb#i4OaCKsAX>(|0axoMz5(WcR1PTlbK~PCSQduB$Wpi{ef&n5h4F(A+hDe6"
    "@4FLfG1potr0S^E$f&mHwf&l>l!;emN%YAXe`^Pr{#KOi<Viuh~RX_2~Xm9EgjXHpZq*?d4x(!Pfe}b2ckXt17cU*QCY"
    "$YG`1qc@nM~nn@Z<V4_P7>*#7<UPkSLK<+*}><?3P&ry?;F-eh<qV-z~LV(dNQfTE!`QGpV_lYRNXdDT&ryfS%Zf-`1D"
    "{{)ojYeuCiYhuSOO9`(*z>)Sp>9*VGsN`Bn9QR>sbqyOq;(%KNzn;FzzsKjFm+*G@@_+JLJY)doS?UF+1*E!=-|k~G(H"
    "UCvDyYeZSTJ!8Ob26ZJgY@E_bEn{861H=n3E|e>>J`FduR_0DRYA1vzf6*{hJXY7!+cngg0s{d60i$RzW-uKF163Uk1Q"
    "rAoL~F+yM<uv<acE!f(mBM0pV*drFdqg3RUIP)7%&!q6hv#s8b>9#d2wi8@6tKMgrC@!doT|M163Up0RjI61uz2v0sk-"
    ")1_M<cB?JsG3I+%(1_1>H2Ll5z4F(A+hDe6@4FLfQ1potr0RaGESy3t4tbA*frDnL{eb1HJ6`;c)(c%2Fw0R8Dnq9d!e"
    "hRI;u6N}s+9KJdGDDOOT#n0_rx*-{sWsr5{`D?S-Pj4n1?+20r7`^%XmjC|E97iKFoj*pL4w$TIoW^oNyqqm%r)J4!cA"
    "r2%9?JFYL7hi6FvT`&-fjzfOr{4<?>v;ZJc#EufB~4nu@uPp19`clJ@tWNR>6a_6zYRfa-PE*gyp{|N44~8s@P5;tgT9"
    "RlvR*>hKcP^Fr|D`UNsx#{t)xcBYj+)!b>Z<u{v)=gT)Bc4`3yvD?yKecUSzGW9gUZz9>bDiwC^7TFqNjmUvT-zd&=W#"
    "?8gf&v;af&vx-0Rb>kFgY<HFdqg3RRjYJ7(q};K~h;DW@&hIb#i4OaCKsAX>(|0axoMz5(WcR1PTlbK~PCSQduB$Wpi`"
    "_6iQ6(pH)z!Nh#;=sI`hi@b2%P;4lpa31Egu0c8UO0s#d8pn;n(5e5n>hDe6@4FL%m1Tg~w0Rb=>1_>&LNQU<f0SN;!3"
    "<e4-1_1;Cf;R#I1TY*12`Yw2hW8Bt2?a3^7Y#BtF)}hTF)}qUF)>;&90m$21_1;Cf;R#I3o#Bb3<e4-1_1;Cf;R#I6)-"
    "Ob2`Yw2hW8Bt2?Q}B1R#K_E(oGslxGy_xXrFtbBS=(o%xIyoLh;~k96!F?OHGm1_>&LNQU<f0RaI800e>o0B=bJ_DCFS"
    "e<PEbEgC#N8%O6RB}WF#=5vp3rNCIvc%N53ZrLi+q}qpeeqRqYq5ivlL!rN<mIja_hqulBt|5j2?E6fxPc~1V8eIS|<1"
    "3*x407iX>aeV>55N~k?-c?T>S1elxkI8;>$kc>u{7A%uUl{4VBp!?ocD-K`xdqga$B-byPiT|JB+nZq3b@_U?i%%%czy"
    "%2#DD^H3J$c4L*rz7nC@)$eqK2ZL^FP;wQn!D1CAoODG26u7D~zI{^6$xd!c3L*v=`WjN=xwxlLv7<T0I>S$8<6JYZ0n"
    "6zSyYN^6Q4PQ%c;UD0PwD3BeS~@N3!P@Ff(EtDd00000"
)


def signed(table: bytes) -> bytes:
    """pe() with a certificate table appended and entered in its header."""
    image = bytearray(pe())
    struct.pack_into("<II", image, 0x98 + 112 + 8 * 4, len(image), len(table))
    return bytes(image) + table


def tampered() -> bytes:
    image = bytearray(signed(SIGNED_ONCE))
    image[0x210] ^= 1
    return bytes(image)


def garbled() -> bytes:
    image = bytearray(signed(SIGNED_ONCE))
    image[len(pe()) + 8 : len(pe()) + 40] = b"\xff" * 32
    return bytes(image)


FIXTURES = {
    # mov eax, 60; xor edi, edi; syscall. The string takes FLOSS past its early
    # exit for files without any, up to where it declines the format.
    "elf-x86_64": elf(62, "<", b"\xb8\x3c\0\0\0\x31\xff\x0f\x05APIARY fixture string\0"),
    # li v0, 4001; syscall: an architecture capa's default backend declines.
    "elf-mips": elf(8, ">", b"\x24\x02\x0f\xa1\0\0\0\x0c"),
    "pe-x86_64": pe(),
    "text": b"APIARY fixture: plain text, not a program.\n" * 20,
}
# Parsed by lief only: capa and FLOSS see the same program as in pe-x86_64.
SIGNED = {
    "pe-signed": signed(SIGNED_ONCE),
    "pe-signed-twice": signed(SIGNED_NESTED),
    "pe-tampered": tampered(),
    "pe-garbled-signature": garbled(),
}

# A .NET program (C#: two methods of one name, an async one, a native import),
# compiled once with the .NET 10 SDK. It is read by dotnet.py, never run.
DOTNET = zlib.decompress(
    base64.b85decode(
        "c-"
        "rk)U2Ggz6+Scj>vin<r;bw+JL7di7CT<AW49!c?ZoyviA($wuYaHfHnY3e_R!gxWoFi~l_pI@i&Q{uBDD{^6e{%r`a+8"
        "GP-qe438)%WL4k_UQa}|HiB_tLR8cAByLV>2YuBjl15e~Sd+t5wp8MVJo_puaos8dinS4a#$8T+o=s9xBQTpg|5x?5qK"
        "dz-~RX5t6lTO}fn_1FqrC^zhmYP?xs$rOpl3|KfG!)HHl9MSVZ{}FMrY5q-"
        "!<ZT+Iw|>R;(OnDq=fqhMX6d!5N(4Jc5Ux=Kqw_*N8PsU@+K<Rf|TqweRSqwqB`-"
        "fT(4K6d>6Qr9^_U37K=RN(s&4dyXX@XWu3YxVdy6+^ti)T9Mtbeymf6W^R9q66Sr(DOCC4A_8<@XMn9O3#x16sSr>+L7"
        "Fc(F$ZvQv%~v|y`h*w~pqJZ-"
        "u7S7&J>bsviArO_N8KdG*UK@miA1(ncQyn=k2S)$_xNr_{q=OH`SaDG;G^1szsG9e5j3%&NJmtTVN|Ew(U_3wv+fe=8z"
        "_eDik#<L-"
        "9YkrpQxM8OQL?jHOEkOdRnZ3W6fD`C~$i)hR6lYMs97DV|Vfz*gL`V8F5Cy^BhNu1ot1Yo6s$v<CDa;qiHrnY-"
        "^BXJ5YD^%iH%x#LRN|yq{O@{IVRwh|br~$mh6qoBRN;ZZ)BEr`+TX0m!ESQf-ZZScne@#&*K+dUK7u`<9C;;HqM~xVdq"
        "oHP+%1m&D->(aM9=jHpTXxZS>3tJ^=Ex_4L-yXT&T<-T|#-"
        "ka#{IYeSdb;v!Ky!`^vWz;8lJLOoKv1oITSFz)#QMb>gs4wI`EA7W;$C9X%&<lWWAJ)x`x8Imtns1g{tN1zox7179-"
        "Ltd9jjebt!(Pqpph;C;pX}L6b!FQp&_9sel?3U6RFs4Cq>wdIM!tid;G0Ve!tzVG3i3C^Wv{TjCH)ZcUE=Lu3Hy_xeTR"
        "@cgnygx?2@^h0492U-"
        "2Q^Z<#kE%1?dPZ5n7X9h9yiK^BZ(naM~xN8|ymyv@FSY3C)Ks!e&ty+95Ff8+ZjNDgO>~zwZyi=QS@?T~Xq`H=$4Q3_w"
        "@tYxEYhZ?0=^BOZ@?T2%fQqVjuBtCK%KO#dmgukSbwUVeICXn&TPeO&ulo2xyGEpemY;o~wX+WSTOIuLuXAE#xB>WQP="
        "1sS2w2+I&;9i0+(l{l(O9BmbrT|&0eBck^Ty(o3jQ<R`y$eYqZ`aZo%gLDbGd=j$CHv{>mq|zAOgny41^{gk4k%O~(N`"
        "4p#%cdvbd78eB_8amK!0>7L8Z1rn^N|05|0Tg;AGK3Xic>YMQJfknjP_32CuPB4Lb^zul#nh_ic-"
        "=;^f~%6g8oI=_tCwyfHl|R9Qd$n_4KxMfgVLDd=&Rd<iEH%pWTOFq(Z+=kBPd{_9DF}yYCyBc4IZ|;NMG6yPf@m#dNxd"
        "W>owBGj26>R@EG4LF=C`8iToXx|jOL&0JAugS5z;^iXPKY>ZN?w!`xAu}R8M(mZSErkYEtjw&GRRU=CRXx6aR1vY7nnE"
        "8Uv9F`LhV|H0jvMgS@bWGD(2^8}>TAtCE07^Nk!^YL@l4ihzIU97lQkhfrBAZz)Fq&q|%(5AcSPcDGWluUST!~MNsjTD"
        "7U=|FyAqVLtQ$$yiWr~Z7YDQ;e+eA^<H(EZ#X)^$`PH4FtGs^a9wva*;oYiRr(JtFvE~=xM#x&E_7165b_u|0a(3R12%"
        "~>t?4zEIt8i*dUBOSBM{IF`Xd-"
        "~jTNymAlM2kn9ZwuYeEQ9I22jV$hr>u}8rr}to?nR!)Rn6cr9$m?@0%yZH&`Inqv)q+)pmF9bnYrPjrgL-upp#B#JO#6"
        "Q2Z-WX$FxdYn$*-"
        "q!?YbOYj4`+cxgvc%v#p6%=W?v<~Vgw=Pkeu={jHU`rw%*>?~h+oD;HXGV>LdbxOSx%%OR(;B=;$UDO@Es8Va)CqB<IB"
        "f7>67#-Decr<Ws92z&5*#y4<m1g7ZB1eOVZR%`ZGjirx8nP^PRXj&SDLh%zG>gAsGHD8VEJ1Vh1>~n$<dai0L!)R-"
        ";+dbNyJ=q7SMa<~BaaQ>kD9X>XCT*DsC8tG3~A7b{>uIsdFJt_l0Uj)-~9R2xJ7<NlEOZPqyQTA^;|Zz2-"
        "(BC0=(H02!!O8KsZ2X)*`_+oPxQwB@n8U(A!GBh!pULr21{>s~-v_V6AJ#HG^9eYS>#7@`qajP4#zUe8ZtCMQUpJ5{C-"
        "9H7<<2uaSbT3+Tv^ge-"
        "HAx>hL?kzKn$gBQtsazXM?`0A1LgZ00S91g#9u5s-~*K4QbVAvO|ACiN$p%Nb6(SDL@YlD0N7)esY-dg@v2ut40wUxiB"
        "X5{VjmRguFjrAjoqhX%4xu1JsZINh)cg*ANN$xCXHuCcqWW@7DJ0M<}7+k&8{jqM7{)>)s`!A($fGx@^9hF*o#I#0Nn0"
        "VOocGk2Q6AvRVYkNsKO1H~aMHcZ#h%fT{+m!n?RZ-mA&cQA0rBAP|{FnZV{|h)0m$4Q5E53X7%YBe@c#6}Iqj-8#xHC-"
        "B1oSb;WA4`){lx#ytrAXUIa2XGxVhK8`OM)KV*y7)4!|1_8DIhVfR{aD)C_u6SZ(yH$QGK&8g9Aj|CYotQX-"
        "4+?6J57(vt8=tpD{P(<J!X5MOECKZ&1BS%Fj7Fb_ZC2|R;k-"
        "#Pp&c$a+=$Y13j$HsFkI5@)B0CyenQYjCeFi)Ivu<&OfCU~5LeNlLg0JVVo9A~nK-Euq*eFAgRvuhq^iIcG<cAwxqC30"
        "*I89fWM&FnXGKPbiw!NZ1U9?{alM)}BbFX3zUPZgW|&htO*KeCe76@E2Ao*Ibu#1m14d2jH6=<Lj~u7gnp_Y@<i>ZZX4"
        "qN~h~9vO^8`c>Oz`Ha4*0Kl*ZqD9L%Y-g8PUbVaOTGldcbHVA#n)$=3osTc~M3ua1Xba4C<|=0!j3~-"
        "F))+1+4z3g%2=TwDVyJn{KE66sDCk;N+)LtWp%CpB0FG6(oiSs<{FrPGh<P#4X4xX%=Bus>gT=mD1V@&evb1Gf0v4J5F"
        ")@3iC6G!OWYuhuvptCmpswg#4n$RZ%vd&Y`-v(=Z77R72JjbD-"
        "Dd8B1V;B3Ts+#{mAw1A*OxyS>F+KDbMSV0{$CWu{eOb@4&M&N|6}<N5Ggtc"
    )
)

# A MIPS program of two segments (exit(0) and filler), packed once with
# `upx -9` 5.3.1. It is unpacked by embedded.py, never run.
MIPS_PACKED = base64.b85decode(
    "e??420RjO4000000000000ICA00001073&00000q00000000mL05kv~00ICg00000000010000006+i$06+i$000mG00"
    "BUd00006009610000100000073u&073u&000s*000s*0000500961+ac-8RZv(V4=@gi00000002Oc002Oc0001V0000"
    "+0ssI2H}@p}e??420RjO40ssgF5I_LTbx*o<6f_V82_PE)I}dg?FhBzUFJKu58ylnr0S`d~01*Iy)15FG1_A&800000K"
    ">q*$F6;mR0pkJy007gKxBnyp51{}6ASD0<3@5z<0Zr31O#%Z11qKH+P17_82?`4g(=<)f4Gs?w5lz!HO%f9n6&4pXP17"
    "_O85$cL(=<)f9UdPbAx+aXO(G*CB_<~{P17_eDJm;0(=<)fEiNxGF-_AnO)@hyH8wXiP17_uIXXK$(=<)fJw87`K~2*%"
    "O+rINMMg(7P17_;NlHsh(=<)fO-@fxQBBh{O;S@-RaRFtP17`3Sz23M(=<)fU0z>cVNKICO=4qYWoBnIP17`JX=-b1(="
    "<)fZEkOHaZS@SO>%Q|b#`|&P17`Zd3t+%(=<)feSUv{flbpiO@f1jg@%VTP17`piHeJi(=<)fjgF6ykxkPyO_Gz8m6n$"
    "@P17`(nVOrN(=<)fot~edp-s~?O`@ZurKYDeP17`}sj922(=<)ft*)=Iu}#x7O|rAJwYIl3P17{Exw^Z&(=<)fy}rM|!"
    "A;XNO~S*(#m2`pP17{U$;!*j(=<)f&Cbuz(M{7dP14iU)z;TEP17{k+1lIO(=<)f-QM5e;Z4&tP2%I^<>u!!P17{!>FV"
    "q3(=<)f?e6dJ@lDe-P4e^f_4fBPP17{^`TG0(1xQWP{r>;|0FVIyR8UDE0001h06+o&{{R3HFaQ7mC;|Wg0D%4f|3Oem"
    "K~h;DaA9L>Wn>^`X?S#Xa%BJ&0ANKx000000001x{{R30000000001t0009F1Q7tQC;k8cC%ymtufG5Q0Hi1&tmXg!JP"
    "m*V0iZ}BBntom1Q7s2Bo6=q5x@Wikd6QVB!mC~B*p*%5CH%Apw9pQ1Q7r_01tRT1Q7r@0q%Gq5y1cZBn|)q74857CGY?"
    "J5C8xN0bqC`kd6QV01tWq0q%GqCGP+M5#RtYB!mC~1Q7r#0pM660l;7(1Q7ry01RM20ghlH6@UN-C5-?6Bn$un1Q7rs0"
    "1RM21Q7rq0ghlH5y1cZE$$5gC5!+B0ghlJ0MB?Mk?sHhC5-?7CGP+MB*p*%6@dTypw9pQ5CH$r00000h=~9In27)bJOK"
    "dzG$8>0010ve0l{!20U<~v00~L}0WL@-010#g00~S00WL@-B!mD2010=(00~Gy1K<D%B`E*_5vl*~010=(1K<D%00~Gy"
    "jN<?R0ENIKkG}u_uebmJ0AL^?0K+IFtmOazBnAKjBmxjK0000CkD>qo1K<D%C%pg!C%ymRue<;dkJ111C)NM-0<owfBn"
    "1Ev1Q7rN1K=Pbb#Qn9Bmxlv0000C5a0k106@4Q5TF19Bt`$~5TO6|000001Q7rP00000FJxtQFLP*Z00000BnAP%JOuz"
    "jG^GFn1K=PbBmxhm0000Cj*|cY1EBCBud@IgBmw{U1GDHO1EJ_7j*$QSBmw{Y0s(*|f`|YJuhRe+C&vI71E4S=j)edO1"
    "QGvwCWHVCue<;Nlc4|rkD~x25Fh{pkD&k{ucH7Iub}`C0$?y91E44&0^lGaBmxhl0000C6yN|81HkAZC%ymZub==FueS"
    "gYBnJQiBnAKlj)edK001B%Bmxim0000C6yN{|C%pg|uc81LBwqjs0^lGaBmxhn0000C1K<D%0<eG~0000DjDr9GB!mD2"
    "6kz}T0D!O|1K<D%BnSWo1QGxFC!_!b1QGxD0>B_4jDr9GB!mD65NH4cjDr9C6kz}RBmxis0000000Q751QGwBC-eXW00"
    "01t000wg000Yq0ssI2Y@cnA01yW~n1Ta{0@8fH0|Vdy2oH#uW83!M2N)p)5dZ>@;tT%(#5`Y&3|aFKA&f#`BjKdo23w9"
    "l2qJ4hA^<`CZT7D-FC;?${5KCLz5n>Hzu*1XtqD8-<|sfACy&29f(Rr4fore(mmr}iAS4119T5zVF9X^XGTAfP28(+j-"
    "RU<oKQNAyfBkN^od7anBNQM51E7cS5boB>wg(umL7!TzVF$ZC*q37zR{#4a93*KstY8;(<=8gAuq%v6F9_XkrTeUC3u7"
    "z)`5&Mm8N2+0Hyb1Y03fX+pkV_6HMF~~0uwz410;7dHw6#f|KHCPFK}{iV=r@MY-TTIcx7h=S0HZxBex;P52XeV{{rAB"
    "A&;ahuc8YtU)KW{_16Rf0HSN4+<v*0AjkXwKp_IaI0K+CL$__XASjmtq97pS1S=E9+IH|Ej!kGASIr-LgSF2O`;Vwovk"
    "nUqxbAItNFjm?uL}^bsc#3jXUuRbSGgQ0)j#^WEz)(55DTVT91j@Zb*<co03ef(fC~f{q5uBMhvCAnpg)d*dk-LC#&7u"
    "t00@5rz(?CI-#+{hfB+xgFoJ6oKmZ(2A@Gdb=D2SO4~&CP6lHctyU>Gxx2%T;#{(q@8`r(Z`4DLU4wnEs3kS%L?c@~z5"
    "f23WtwpuA{qP2@M|%VFBo%*4V;S$!z7zlGB!q`c0B_CR+Z~K+jDi_oMi46nx?pExXTS##XH(v17j{HX0H%MC;xeE%cX^"
    "CrQvnpCB<IUZ1a%YEO~-;;BM$)Aa5I31;25v5|FCXhn`CK#h+m>iV1VxrhF^o{rPu$`tD6M-+h2a06o5PeAy|*2M>IlE"
    "RTN^YGuR|Njv^}u!#Z7SKD;NV6kvnv)2V|nb~`8k{Wk&!M8B?GI3ECH2ZI?BucUupm~|f{cTfNHjs=ebfCFF$>l}|O?O"
    "z0syN1~yw~PPi1a}jz8|Icnt`DCNBb&yWlDP>Jvv&*+1)qCe={KhHmH(SZ1iK~8Bmx41wyp%zG?)TQkB?(^>82SVkZiB"
    "MBd@pB8vlRkueQmrwE$eNv;bJIvj9}DvW!-tYZ`w{Nar+j2hz~=+pl{#ucrV!CqTm-c3rtJf}5|P0|W;M5Z%7FSr-hAm"
    "Ai*KjOM4$g1Z-t<$nh>ltV{$-J}a|5Mmqe1v4y+)^*P|KPXcmBXca<EbA-?UHJo90A?dzPeZ-sKHEDGI6_1BE0l083w-"
    "-4{*Mch045Na1|zjX!Lg+%CyUPyzGT`yTO<=QBtKvO|BS+fU8X@u|3i$!kJnC^5Z^^$cask6#z+)m;{ih(P<vocSmOf%"
    "V;7hqf7eua=@P>RB*tfJ<rW2Q-?D@47@MT18m>@ig;k?hx8EC<>)*zrxJh$I0ahdsdmKi-v9(dt7<&*B08{(hKJ2~ATN"
    "eW2px=PwI$HT#+b|(EM+gENf9lt4AHL5LRzQ$1V*+Po1OM)TBohY$mnb6wKp-mv12DXA4IfY=0+6617rQvV-9?W>`~p`"
    "a0#%SB2S8|JJXbmIqQ-w84YX%07^PFF11Rpw7`TrgrvfWP62K!5;}PcujwAm73?`wC8C-kY6lS}BI_R3-!^1plxeo&{T"
    "jrYs+$OaE0ZRk0x>ndT*UPI96bIu6>weQb19MRi7;}I$V`4z}G<99O1~5YBdm)1$_XNhXWrH1i!;E6XlnmAl!h52RMw6"
    "Y%&XxCP8;)#&WHbfWXDS<-v1A5^k5H$n!GQh8jzafhpL?u%c&-!^&s!Ko3+{#`S_j8|Is&*M$F4hF;T!|PpC=gG0sG%)"
    "gM|wBAoJh>?{hF+OUuGU59dS{mwk)>;nOvBbQ?n)n;<ksA;GwbUoSAmiw6i2E5aackzX?phi)T8*RVE8w_k4{`rb9s4-"
    "zLhFH->`NMmG=5^q4a90P|_$}!i#{*jXq$8#`ZUbrv)s{_yz026>Ci=ThZ)S3o>+gk{~0v`e)dwn+oaG2{w7wg_24ZJ`"
    "Trzj|!{K5?{8($2srCU4#1Hd#GE|$SVgFiFidN_0&dt;7s(Quk37juFK11o1dHlsrz)3*ab4g)t+n<FGFb2A60Yo7|Ng"
    "#)_;zu|CAx(f*Jd3XukJD+END3|?^3GX{Nmq+6$6I0~5&<qhAg8}{)?43Fn*AoIKum`{z7(!1k2w&2pLThVlH*d2M!99"
    "2Z`?s4r8ey!iGjC;=32U=RH(^%acl&qXl1^uXlkscYvF<K3O%N(S1ST=ZF7`N`4Cj-V?`R`5NLwE#1)|Ev!s(AowTP2Y"
    "4<!!0uagrK0k0X_n)DE-@L-BB>0Eqt4+UQW_mjKR@VdiC3(GeH2nJi8hW|hi7key?!0GNA6s%&0r|16B&?e9)JjY)nrU"
    "Hkt?qj>~&!9Umu+E=H0iF;5{=^$iv`ZQos}L6}k2FowG>?yukB^Y13Db{XOh}q0nr3jgKwCUGX_}^KG%zeEBq*_9q99Y"
    "R;9J8I+7|Gb_oy2K7enX^Ulcn7N9|#{6A<%biyqz+I^VTd{Lv%lC%d1e=NsRTI0h%EUqGP4lO|i!K&Sm+dwn+qVF{M!<"
    "18j{_lOU(*en+n7X<g)RiQ^+J7W(B?+cru?>9pMcTWUQUy!YgTrlGTU~@mpr}@SZSC;}nFd<d1poaX~kn;nZ{oki!z#6"
    "|8n>j}Z@vx2ur+WdX0wO3C8Y2hUQ#S{uX&Oe8K#x2)G?1ognlLOVBp}O$%VkLK@DL1p5C{;!WvP_}M7MyTh{Dk0*YA+0"
    "1p^;f&VbZ$7ncJo6{h>1@EdOc`rD6Bk7%A?nvakB5D@SkhMH-o0B5fU49(F4!;pxVR~vU@t*M7dvs{A&!A}@%kveK{!>"
    "0dBrIU1K>qpy+OZ1`vA`~u=$G5W!YPzm<kj9@oZ!-V{Y^GbBJ69+m8xOx55Db{xOZ?JwlOjJK00ht6lWq^HkD&~oG$if"
    "1?UN({K=|vS8>cJ52-(0hOS9o8PXQsWqt->g^!@Ke3j@AXfB{#HN<0mK0JYt<TSp`d26I9r4+jw%YNvKTkd7-08v)%-9"
    "d7xc&R>fUct9sO)vc@Y0q%GqHx5S??$>T8)$i|zsRsdI7dum3d$%Wg03#Pq;QNQ$)>wpJD$Q7@z+g+aZJ~uHIbcPO3l)"
    "L~CF|bUt&9^S3?m^I2Ok@NYwh1-E$$5gAJ-3iuiL)!&v+w|ZvZd<Tc1CDLHAlCpQq0+iC-xHvICd{JOKdzG$Dy{0s+C@"
    "-nO@J@*zkh3ra99NF@h!0^A-UvI|V#33tK+NI<>!?mlNFDYL2n?h_9ea5aO_+X0{G5Fcoors<;q005Yf4&G=lb2G1XaC"
    "mTu0|&k!4~su%A5Me0c>n4a=NE-z8Qf$07X}3>vlHjFx9`6PFJxtQFLP*ZZ#+9eG^I*r=tAQ!>p28LA4@A;By;QMHxWz"
    "!|NnngP*^QBE-)Z>VQzGDAZ=xBW@KMua%Ew3Whf~uApalM{%>+1Ze?X;7+xqWPhV6`P)12iMKz7Z=qxD;`)74iJ*>6v)"
    "dx`z_Z6GZpW5v`9Z~`ZK+h8vU@y~qbtfMK0W%wq?{<2&D?l=f2m6#O*FC8g)O#iZD<Tg~(=}EA7Z3*w2m}oHf;0fv4Qo"
    "8%h!jVYzo4<PP%t&~>l7FL(R`llQy&HZ2Y{iaxs*)S(t#)Y0G+`uktatq=XWHS1rIRA=W{PiH!Nchk5`ON&j6<r>*KC7"
    "B^x4dJ2RmNG)?D%_umiort{M@P1F7HwC}T`X_`yz5d!PS>8~8oId2E&H>YWu&IO+b<Fes~Xqu*_-=p1!bWPWEFWVXq*{"
    "TQE0002cqyR_&0RIXABuQ>&Z#p1UXlZjGW@&6?AZc?TaA9L>Wn>_CX>@2HbZBKDRZv(UWq4&{b#!53Y-J#DVPk7$av*4"
    "QbZ|N^FLiKuE^}rsZe?^JBnki|Nn|=8RZv(UH7+wTAVY6(d2(rIXmlVbLn$CJIXN~hGB7eWAarPDAXQLUAXH^xZ7v`|Y"
    "-}J>X=iA3b0AV>b7gXNWn?ZOBnkik00000RZv(V00000RZv(V4v7K@002Oc000s|SZxUuv+Vg3002Oc0000#0001h"
)
# Seen by embedded.py only.
PACKED = {
    "elf-mips-upx": MIPS_PACKED,
    "elf-mips-upx-altered": MIPS_PACKED.replace(b"UPX!", b"YTS\x99"),
    # a capture that lost its end: UPX cannot unpack it, and must say so
    "elf-mips-upx-cut": MIPS_PACKED[:3000],
}
