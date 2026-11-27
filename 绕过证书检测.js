const P12_PASSWORD = "hooker";
let dumpedKey = false;
let dumpedChain = false;

function safeHook(label, fn) {
    try { fn(); console.log("[+] " + label); }
    catch (e) { console.log("[~] " + label + " 跳过: " + e); }
}


function findModule(name) {
    return (Process.getModuleByName || Process.findModuleByName).call(Process, name);
}



// chainArr 必须是调用方构造好的 Certificate[]，函数内不再做类型判断
function dumpP12(pri, chainArr, filePath) {
    try {
        const KeyStore = Java.use("java.security.KeyStore");
        const FileOutputStream = Java.use("java.io.FileOutputStream");
        const StringClass = Java.use("java.lang.String");

        const ks = KeyStore.getInstance("PKCS12");
        ks.load.overload('java.io.InputStream', '[C').call(ks, null, null);
        const pass = StringClass.$new(P12_PASSWORD).toCharArray();
        ks.setKeyEntry("client", pri, pass, chainArr);
        const out = FileOutputStream.$new(filePath);
        ks.store(out, pass);
        out.close();
        console.log("[mTLS] 导出成功: " + filePath);
    } catch (e) {
        console.log("[mTLS] 导出失败: " + e);
    }
}

function rao() {
    const ArrayList = Java.use("java.util.ArrayList");
    const Certificate = Java.use("java.security.cert.Certificate");

    const ts = () => {
        const d = new Date(), p = n => String(n).padStart(2, '0');
        return "" + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + "_" + d.getTime();
    };

    // getFilesDir() 路径永远正确，且会自动创建目录
    let canDump = true, baseDir = "";
    try {
        const app = Java.use('android.app.ActivityThread').currentApplication();
        baseDir = app.getApplicationContext().getFilesDir().getAbsolutePath() + "/";
    } catch (e) {
        canDump = false;
        console.log("[!] 无法取得导出目录，mTLS 导出禁用: " + e);
    }

    // ===== mTLS：无条件注册，回调整段兜底，异常绝不传播给 App 双机证书验证绕过=====
    const PKE = Java.use("java.security.KeyStore$PrivateKeyEntry");

    PKE.getPrivateKey.implementation = function () {
        const key = this.getPrivateKey();
        try {
            if (canDump && !dumpedKey) {
                dumpedKey = true;
                const cert = this.getCertificate();
                const chain = Java.array('java.security.cert.Certificate', [Java.cast(cert, Certificate)]);
                dumpP12(key, chain, baseDir + "client_dump_" + ts() + ".p12");
            }
        } catch (e) { console.log("[mTLS] getPrivateKey 异常: " + e); }
        return key;
    };

    PKE.getCertificateChain.implementation = function () {
        const chain = this.getCertificateChain();
        try {
            if (canDump && !dumpedChain) {
                dumpedChain = true;
                const key = this.getPrivateKey();
                dumpP12(key, chain, baseDir + "chain_dump_" + ts() + ".p12");
            }
        } catch (e) { console.log("[mTLS] getCertificateChain 异常: " + e); }
        return chain;
    };

    console.log("[mTLS] 导出钩子已就绪；触发网络请求后导出 p12，导入 Burp 时密码填 " + P12_PASSWORD);

    // ===== 服务器证书校验绕过：每段独立隔离 =====单机证书检测绕过



    safeHook("TrustManager + SSLContext.init", () => {
        const X5 = Java.use('javax.net.ssl.X509TrustManager');
        const MyTM = Java.registerClass({
            name: 'com.liufeng.TrustManager',
            implements: [X5],
            methods: {
                checkClientTrusted: function () {},
                checkServerTrusted: function () {},
                getAcceptedIssuers: function () { return []; }
            }
        });
        const TMs = Java.array('javax.net.ssl.TrustManager', [MyTM.$new()]);
        const SC = Java.use('javax.net.ssl.SSLContext');
        SC.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom')
            .implementation = function (k, t, sr) { return this.init(k, TMs, sr); };
    });

    safeHook("HostnameVerifier", () => {
        const HV = Java.use('javax.net.ssl.HostnameVerifier');
        const MyHV = Java.registerClass({
            name: 'com.liufeng.MyHostnameVerifier',
            implements: [HV],
            methods: { verify: function () { return true; } }
        });
        const v = MyHV.$new();
        const HUC = Java.use('javax.net.ssl.HttpsURLConnection');
        HUC.setDefaultHostnameVerifier(v);
        try {
            HUC.setHostnameVerifier.implementation = function (x) { return this.setHostnameVerifier(v); };
        } catch (e) {}
    });


     //okhttp3
    safeHook("okhttp3.CertificatePinner", () => {
        const CP = Java.use('okhttp3.CertificatePinner');
        CP.check.overload('java.lang.String', 'java.util.List').implementation = function () {};
        try {
            CP.check.overload('java.lang.String', '[Ljava.security.cert.Certificate;').implementation = function () {};
        } catch (e) {}
        try {
            CP.findMatchingPins.implementation = function () { return ArrayList.$new(); };
        } catch (e) {}
    });

    // 暴力绕过 Network Security Config
    safeHook("NSC cleartext", () => {
        const NSC = Java.use('android.security.net.config.NetworkSecurityConfig');
        NSC.isCleartextTrafficPermitted.overload().implementation = function () { return true; };
    });

    safeHook("NSC pin 校验", () => {
        const NSTM = Java.use('android.security.net.config.NetworkSecurityTrustManager');
        NSTM.checkPins.implementation = function () {};
    });

    //针对conscrypt
    safeHook("conscrypt TrustManagerImpl", () => {
        const TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TMI.checkTrustedRecursive.overloads.forEach(function (ov) {
            try { ov.implementation = function () { return ArrayList.$new(); }; }
            catch (e) { console.log("[~] conscrypt 某个重载跳过: " + e); }
        });
    });

    // WebView
    safeHook("WebViewClient", () => {
        const WVC = Java.use('android.webkit.WebViewClient');
        WVC.onReceivedSslError.implementation = function (view, handler, error) { handler.proceed(); };
    });

     // 针对 Google Cronet
    safeHook("Cronet", () => {
        const B = Java.use('org.chromium.net.CronetEngine$Builder');
        const m = B.enablePublicKeyPinningBypassForLocalTrustAnchors.overload('boolean');
        m.implementation = function () { return m.call(this, true); };
    });

    // ===== Native：hook 真正决定校验模式的 SSL_CTX_set_verify / SSL_set_verify =====
    try {
        const ssl = findModule('libssl.so');
        ['SSL_CTX_set_verify', 'SSL_set_verify'].forEach(function (name) {
            try {
                const p = ssl.getExportByName(name);
                if (p) Interceptor.attach(p, { onEnter: function (args) { args[1] = ptr(0); } });
            } catch (e) {}
        });
    } catch (e) { console.log("[~] libssl 不可用: " + e); }

    try {
        const fl = findModule('libflutter.so');
        const pat = "FF C3 01 D1 FD 7B 01 A9 FC 6F 02 A9 FA 67 03 A9 F8 5F 04 A9 F6 57 05 A9 F4 4F 06 A9 08 0A 80 52 48 00 00 39";
        Memory.scan(fl.base, fl.size, pat, {
            onMatch: function (address) {
                console.log("[+] ssl_verify_result @ " + address);
                Interceptor.attach(address, { onLeave: function (retval) { retval.replace(ptr(1)); } });
            },
            onComplete: function () {}
        });
    } catch (e) { console.log("[~] libflutter 跳过: " + e); }

    console.log("[*] 注册完成；请逐段确认上面是 [+] 还是 [~]");
}

Java.perform(function () { rao(); });




















































