# تحليل مشكلة تسجيل الدخول في 2nr 2.1.18-prod

مصدر التحليل: تفكيك `classes.dex` و`classes2.dex` من الـ base APK مباشرة (بدون مصدر أصلي).
كل ما في «الأدلة» أدناه مقروء من البايتكود. ما ليس مثبتاً مكتوب تحت «غير مثبت».

## الخلاصة

الرسالة الظاهرة **ليست خطأ تحليل JSON في استجابة نجاح**. هي ناتجة عن مسار معالجة أخطاء HTTP:
عندما يردّ الخادم على `auth/login` (أو `config`) بحالة غير ناجحة **وجسمها نص/HTML وليس JSON**،
يحاول التطبيق تحليل ذلك النص على أنه JSON فيفشل، ثم **يعرض نص الاستثناء الخام للمستخدم**.
التقطع يعني أن الخادم (أو شيئاً في الطريق إليه) يردّ أحياناً بهذا الشكل وأحياناً لا.

## الأدلة (من الكود)

1. `NetworkModule.repository()`: Retrofit على `https://api.2nr.xyz/` مع `GsonBuilder().setLenient()`،
   ومهلة اتصال، و`HttpLoggingInterceptor` بمستوى `BODY` كـ network interceptor.
2. `RemoteService`: `@POST("auth/login") suspend fun login(@Body LoginRequestModel): Response<LoginResponseModel>`
   و`@GET("config") suspend fun config(): Map<String, ConfigActionResponseModel>`.
3. `LoginUseCase$invoke$2`: يجلب `config` أولاً (مرة واحدة ويخزّنها في الذاكرة)، ثم يستدعي `login`،
   ويقبل **HTTP 200 فقط** (الثابت 200 مقروء من البايتكود)؛ وإلا `throw HttpException(response)`.
   عند 200 لا يقرأ الجسم، بل يستخرج التوكن من ترويسة `Set-Cookie` بالتعبير `token=(.*?);`.
4. `ApiCallUseCase$getResponse$2` (try/catch العام):
   - `IOException` ← غلاف خطأ الشبكة `ResultWrapper$a`.
   - `HttpException` ← `ApiCallUseCase.access$getErrorBody(...)`.
   - غير ذلك ← `GenericError` برسالة نصية ثابتة من الموارد.
5. `ApiCallUseCase.access$getErrorBody`: يقرأ `errorBody().string()` ثم
   `new Gson().fromJson(body, ApiErrorModel.class)` **بلا حماية من الجسم غير JSON**.
   عند الفشل يدخل `catch (Throwable e)` الذي يبني `GenericError(code, e.getMessage() ?: <نص افتراضي>)`،
   أي **يمرّر رسالة الاستثناء الخام إلى واجهة المستخدم**.
6. `Gson.fromJson(JsonReader, TypeToken)` يفعّل `setLenient(true)` ويغلّف `IllegalStateException`
   داخل `JsonSyntaxException(Throwable)`، ورسالة هذا الأخير هي `cause.toString()`.

### لماذا هذا هو المسار الأرجح
النص الظاهر في تقريرك يبدأ بـ `java.lang.IllegalStateException: Expected BEGIN_OBJECT but was STRING ...`.
البادئة `java.lang.IllegalStateException:` تظهر فقط عندما يُغلَّف الاستثناء داخل `JsonSyntaxException`
(النقطتان 5 و6). لو كان الاستثناء قد خرج من محوّل Retrofit مباشرة (استجابة 200 بجسم نصي)
لكانت الرسالة بدون هذه البادئة ولظهر النص الافتراضي من النقطة 4 بدلاً منها.
وعبارة `line 1 column 1 path $` تعني أن الجسم يبدأ بنص (مثل `<html>` أو `Too Many Requests` أو `error code: 1015`).

## غير مثبت (لا أستطيع إثباته من هنا)

- **رمز الحالة الفعلي** (429؟ 502؟ 503؟ 403؟) ونص الجسم و`Content-Type`. أحتاج تسجيلاً حقيقياً لمحاولة فاشلة.
- **أي نداء فشل**: `auth/login` أم `config`؟ كلاهما يمرّ بنفس المعالجة وينتج نفس الرسالة.
- **لماذا يردّ الخادم هكذا أحياناً**: ضغط/Rate-limit، بوابة/CDN، حجب من شبكة الواي فاي، أو غيره.
  هذا قرار من جهة الخادم أو الشبكة ولا يُحلّ بالكامل من التطبيق.

## ما يفعله الباتش (`patch/`)

يضيف `fix.nr.RetryInterceptor` كـ **application interceptor** في OkHttp، لنداءَي `auth/login` و`config` فقط:

- إن جاء ردّ **408 / 429 / 5xx** وجسمه **ليس JSON** ← إعادة المحاولة حتى 3 مرات بتأخير 0.6ث ثم 1.2ث.
- أي ردّ آخر (نجاح، أو خطأ JSON حقيقي مثل كلمة سر خاطئة) يمرّ كما هو، فلا يُعاد إرسال بيانات الدخول بلا داعٍ.
- كل محاولة فاشلة تُسجَّل في Logcat بالوسم `NRFix`: الحالة، `Content-Type`، وأول 256 حرفاً من الجسم.
  لا يُسجَّل جسم الطلب ولا بيانات الدخول.
- لا يغيّر شيئاً آخر: نفس الواجهات، نفس معالجة الأخطاء الأصلية.

## ما لن يحلّه هذا الباتش

- إن كان الفشل ثابتاً (حجب/403 من WAF مثلاً) فالإعادة لن تنجح، لكن سجلّ `NRFix` سيُظهر السبب الحقيقي.
- بعد استنفاد المحاولات تظهر الرسالة الخام الأصلية كما هي. لم أغيّر نص الخطأ عمداً حتى لا أُخفي المشكلة
  قبل معرفة الاستجابة الفعلية؛ تحويله إلى رسالة مفهومة خطوة تالية بعد التشخيص.
- التوقيع الجديد يعني: يجب حذف النسخة الأصلية قبل التثبيت، ولن يعمل **تسجيل الدخول عبر Google/Facebook**
  (مرتبطان ببصمة التوقيع الأصلية). الدخول بالبريد وكلمة السر غير متأثر بذلك.

## ملاحظة أمنية
مستوى `HttpLoggingInterceptor.Level.BODY` في النسخة الأصلية يطبع أجسام الطلبات والردود في Logcat،
ومنها طلب الدخول (يحوي كلمة السر). لا تنشر Logcat الخام قبل حذف هذه الأسطر.

## جمع الدليل الناقص
على نفس الهاتف عبر Wi‑Fi، مع تفعيل Wireless debugging واقتران `adb` داخل Termux:

    adb logcat -c
    # كرّر تسجيل الدخول حتى يفشل
    adb logcat -d -s NRFix OkHttp AndroidRuntime > nr_log.txt

افتح الملف واحذف أي سطر فيه `password` أو `email` قبل مشاركته. المطلوب: سطر `HTTP <الرمز> content-type=... body=...`.
