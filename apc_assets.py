"""Amendment 0.11.5 (SPEC section 19): stablecoins measured on chain, for the whole world (2026-10-26). For each
(network, asset): symbol and decimals from the token (eth_call symbol(), decimals()), the EIP-712 domain name and
version under which real executed EIP-3009 signatures recover their `from` (oracle/world_20261026, bundles/
real_world_20261026), and whether the deployed token refuses a high-s signature (tools/probe_lows_usdc.py: eth_call of
transferWithAuthorization, value 0, a throwaway key: the low-s call returns, the same signature with s' = n - s
reverts "ECRecover: invalid signature 's' value"). Read only by the report (member `asset`) and by the high-s rule of
Amendment 0.3.2; an asset outside the table is not guessed.
The rows of SPEC 32.29 (g) (2026-12-26) were measured by tools/measure_assets.py, not from executed payments (read
for some of them only, SPEC 32.29 (g)): the name and version are the ones the token's DOMAIN_SEPARATOR() gives, or, where it has no such
function, the ones under which it takes a low-s signature; n - s reverts, with the token's own message."""

# (network, asset lower case): (symbol, decimals, EIP-712 name, version, high_s_refused, evidence)
ASSETS = {
    ("eip155:8453", "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"): ("USDC", 6, "USD Coin", "2", True, "0.3.2, 2026-10-24"),
    ("eip155:84532", "0x036cbd53842c5426634e7929541ec2318f3dcf7e"): ("USDC", 6, "USDC", "2", True, "0.3.2, 2026-10-24"),
    ("eip155:1", "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"): ("USDC", 6, "USD Coin", "2", True, "probe_eth_usdc"),
    ("eip155:43114", "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e"): ("USDC", 6, "USD Coin", "2", True, "probe_avax_usdc"),
    ("eip155:42161", "0xaf88d065e77c8cc2239327c5edb3a432268e5831"): ("USDC", 6, "USD Coin", "2", True, "probe_arb_usdc"),
    ("eip155:10", "0x0b2c639c533813f4aa9d7837caf62653d097ff85"): ("USDC", 6, "USD Coin", "2", True, "probe_op_usdc"),
    ("eip155:143", "0x754704bc059f8c67012fed69bc8a327a5aafb603"): ("USDC", 6, "USDC", "2", True, "probe_monad_usdc"),
    ("eip155:42220", "0xceba9300f2b948710d2653dd7b07f33a8b32118c"): ("USDC", 6, "USDC", "2", True, "probe_celo_usdc"),
    ("eip155:42220", "0x48065fbbe25f71c9282ddf5e1cd6d6a887483d5e"): ("USD\u20ae", 6, "Tether USD", "1", True, "probe_celo_usdt"),
    ("eip155:42220", "0xd2ab3c9a02dbbab236bfec45d1d755df4267f771"): ("USAT", 6, "Tether America USD", "1", True,
                                                                   "probe_celo_usat"),
    ("eip155:8453", "0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42"): ("EURC", 6, "EURC", "2", True, "probe_base_eurc"),
    ("eip155:137", "0xe7c3d8c9a439fede00d2600032d5db0be71c3c29"): ("JPYC", 18, "JPY Coin", "1", True, "probe_polygon_jpyc"),
    # SPEC 32.29 (g), 2026-12-26: DOMAIN_SEPARATOR(), symbol(), decimals() and the probe
    ("eip155:84532", "0x808456652fdb597867f38412077a9182bf77359f"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:9745", "0xb8ce59fc3717ada4c02eadf9682a9e934f625ebb"): ("USDT0", 6, "USDT0", "1", True, "32.29 (g)"),
    ("eip155:988", "0x779ded0c9e1022225f8e0630b35a9b54be713736"): ("USDT0", 6, "USDT0", "1", True, "32.29 (g)"),
    ("eip155:2201", "0x78cf24370174180738c5b8e352b6d14c83a6c9a9"): ("USD\u20ae0", 6, "USD\u20ae0", "1", True, "32.29 (g)"),
    ("eip155:1", "0x1abaea1f7c830bd89acc67ec4af516284b1bc33c"): ("EURC", 6, "Euro Coin", "2", True, "32.29 (g)"),
    ("eip155:1", "0x70e8de73ce538da2beed35d14187f6959a8eca96"): ("XSGD", 6, "XSGD", "2", True, "32.29 (g)"),
    ("eip155:1", "0xc08e7e23c235073c6807c2efe7021304cb7c2815"): ("XUSD", 6, "XUSD", "2", True, "32.29 (g)"),
    ("eip155:14", "0xe7cd86e13ac4309349f30b3435a9d337750fc82d"): ("USD\u20ae0", 6, "USD\u20ae0", "1", True, "32.29 (g)"),
    ("eip155:25", "0x3d7f2c478aafdb65542bcb44bceec05849999d2d"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:25", "0xa6de01a2d62c6b5f3525d768f34d276652c554c8"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:51", "0xb5ab69f7bbada22b28e79c8ffaece55ef1c771d4"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:56", "0xf81ac2e1a0373dde1bce01e2fe694a9b7e3bfcb9"): ("XUSD", 6, "XUSD", "2", True, "32.29 (g)"),
    ("eip155:130", "0x078d782b760474a361dda0af3839290b0ef57ad6"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:137", "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"): ("USDC", 6, "USD Coin", "2", True, "32.29 (g)"),
    ("eip155:137", "0xdc3326e71d45186f113a2f448984ca0e8d201995"): ("XSGD", 6, "XSGD", "2", True, "32.29 (g)"),
    ("eip155:146", "0x29219dd400f2bf60e5a23d13be72b486d4038894"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:196", "0xb6ceceab302e2e4948951ee7843fc24e92933061"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:324", "0x1d17cbcf0d6d143135ae902365d2e5e2a16538d4"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:338", "0x31f7538adb53cf16350e6b0c89d03d91b7d12c46"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:338", "0xeb33dc5fac03833e132593659e1de7256ab59794"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:480", "0x1c60ba0a0ed1019e8eb035e6daf4155a5ce2380b"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:480", "0x79a02482a880bce3f13e09da970dc34db4cd24d1"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:998", "0x2b3370ee501b4a559b57d449569354196457d8ab"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:999", "0xb88339cb7199b77e23db6e890353e22632ba630f"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:1301", "0x31d0220469e10c4e71834a79b1f276d740d3768f"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:1328", "0x4fcf1784b31630811181f670aea7a7bef803eaed"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:1329", "0xe15fc38f6d8c56af07bbcbe3baf5708a2bf42392"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:1439", "0x0c382e685bbeefe5d3d9c29e29e341fee8e84c5d"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:1776", "0xa00c59ff5a080d2b954d0c75e46e22a0c371235a"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:1952", "0xdec90b78111ba2fc6fc6d84d8b9ec159a2d4b9b3"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:2818", "0xcfb1186f4e93d60e60a8bdd997427d1f33bc372b"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:4663", "0x5fc5360d0400a0fd4f2af552add042d716f1d168"): ("USDG", 6, "Global Dollar", "1", True, "32.29 (g)"),
    ("eip155:4801", "0x66145f38cbac35ca6f1dfb4914df98f1614aea88"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:4801", "0xe479eca5740ac65d6e1823bea2f1c08bc14e954f"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:5042", "0x3600000000000000000000000000000000000000"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:5042", "0xbbe6aab0ed76e90aea0d1cd978ec231c8adcdf8b"): ("GBPA", 6, "Agant GBP", "1", True, "32.29 (g)"),
    ("eip155:5042", "0xbef5f6d51cb62b58e6a8f77868681825c6fe21c1"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:5042", "0xe7c3d8c9a439fede00d2600032d5db0be71c3c29"): ("JPYC", 18, "JPY Coin", "1", True, "32.29 (g)"),
    ("eip155:5042", "0xf197ffc28c23e0309b5559e7a166f2c6164c80aa"): ("MXNB", 6, "MXNB", "2", True, "32.29 (g)"),
    ("eip155:5042", "0xfb0705023603dc86325b83d9ff6b0da7921fec17"): ("TRYB", 18, "TRYB", "2", True, "32.29 (g)"),
    ("eip155:8453", "0x0a4c9cb2778ab3302996a34befcf9a8bc288c33b"): ("XSGD", 6, "XSGD", "2", True, "32.29 (g)"),
    ("eip155:9745", "0x2d661c89d812261039af9764eceaaee884f5f67f"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:9745", "0x3ee196e78d4d4248b849b8e1c7f44c5457fafd2c"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:9746", "0x98afa0f93dd993b736399f9074edcebd1985a330"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:9746", "0xe67fb267022cba8064dd388cc2fed724f3120d9d"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:10143", "0x534b2f3a21130d7a60830c2df862319e593943a3"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:36900", "0x9cb8142aebbcdc60af7c97af897a67a8f3ca71c2"): ("USDC.e", 6, "USDC.e", "2", True, "32.29 (g)"),
    ("eip155:42161", "0xe333e7754a2dc1e020a162ecab019254b9dab653"): ("XSGD", 6, "XSGD", "2", True, "32.29 (g)"),
    ("eip155:43111", "0xad11a8beb98bbf61dbb1aa0f6d6f2ecd87b35afa"): ("USDC.e", 6, "Bridged USDC (Stargate)", "2", True, "32.29 (g)"),
    ("eip155:43113", "0x5425890298aed601595a70ab815c96711a31bc65"): ("USDC", 6, "USD Coin", "2", True, "32.29 (g)"),
    ("eip155:43113", "0x5e44db7996c682e92a960b65ac713a54ad815c6b"): ("EURC", 6, "EUR Coin", "2", True, "32.29 (g)"),
    ("eip155:43114", "0x431d5dff03120afa4bdf332c61a6e1766ef37bdb"): ("JPYC", 18, "JPY Coin", "1", True, "32.29 (g)"),
    ("eip155:43114", "0xb2f85b7ab3c2b6f62df06de6ae7d09c010a5096e"): ("XSGD", 6, "XSGD", "2", True, "32.29 (g)"),
    ("eip155:43114", "0xc891eb4cbdeff6e073e859e987815ed1505c2acd"): ("EURC", 6, "Euro Coin", "2", True, "32.29 (g)"),
    ("eip155:57073", "0x2d270e6886d130d724215a266106e6832161eaed"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:57073", "0x7956db5b0e49d12cf9f1216bbb8f60e2d719a63f"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:59144", "0x176211869ca2b568f2a7d4ee941e073a821ee1ff"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:80002", "0x41e94eb019c0762f9bfcf9fb1e58725bfb0e7582"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:81224", "0xd996633a415985dbd7d6d12f4a4343e31f5037cf"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:98866", "0x222365ef19f7947e5484218551b56bb3965aa7af"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:98867", "0xcb5f30e335672893c7eb944b374c196392c19d18"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:181228", "0x401ecb1d350407f13ba348573e5630b83638e30d"): ("USDC.e", 6, "Bridged USDC", "2", True, "32.29 (g)"),
    ("eip155:190415", "0x401ecb1d350407f13ba348573e5630b83638e30d"): ("USDC.e", 6, "Bridged USDC", "2", True, "32.29 (g)"),
    ("eip155:421614", "0x75faf114eafb1bdbe2f0316df893fd58ce46aa4d"): ("USDC", 6, "USD Coin", "2", True, "32.29 (g)"),
    ("eip155:763373", "0x14e4ae1e59676865c8c76362e2d13156880315d6"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:763373", "0xfabab97dce620294d2b0b0e46c68964e326300ac"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:812242", "0x6d7f141b6819c2c9cc2f818e6ad549e7ca090f8f"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:5042002", "0x3600000000000000000000000000000000000000"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:5042002", "0x89b50855aa3be2f677cd6303cec089b5f319d72a"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:11142220", "0x01c5c0122039549ad1493b8220cabedd739bc44e"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:11155111", "0x08210f9170f89ab7658f0b5e3ff39b0e03c594d4"): ("EURC", 6, "EURC", "2", True, "32.29 (g)"),
    ("eip155:11155111", "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
    ("eip155:11155420", "0x5fd84259d66cd46123540766be93dfe6d43130d7"): ("USDC", 6, "USDC", "2", True, "32.29 (g)"),
}


def info(network, asset, amount):
    """The report member `asset`, or None for an asset outside the table. amount: the atomic integer."""
    a = ASSETS.get((network, asset))
    if a is None:
        return None
    sym, dec, name, ver, _, _ = a
    q, r = divmod(amount, 10 ** dec)
    frac = ("%0*d" % (dec, r)).rstrip("0") if dec else ""
    return {"symbol": sym, "decimals": dec, "amount": "%d%s" % (q, "." + frac if frac else ""),
            "eip712": {"name": name, "version": ver}}
