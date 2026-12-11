# Keep Android WebView JavascriptInterface bridge methods.
-keepclassmembers class dev.microsandbox.android.AndroidWebViewEngine$JsBridge {
    @android.webkit.JavascriptInterface <methods>;
}
