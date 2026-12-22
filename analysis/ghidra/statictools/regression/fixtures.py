"""Harmless files for evidence_check.py, assembled here byte by byte (#4740).

No third-party binaries: the PE imports a few Windows functions and returns 0,
the ELF files exit at once. They are parsed, never run.
"""

import base64
import struct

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
