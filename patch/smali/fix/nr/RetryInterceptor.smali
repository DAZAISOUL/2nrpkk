.class public final Lfix/nr/RetryInterceptor;
.super Ljava/lang/Object;
.implements Lokhttp3/Interceptor;
.source "RetryInterceptor.java"

# OkHttp *application* interceptor.
# For auth/login and config only: if the server answers with a transient
# failure (HTTP 408 / 429 / 5xx) whose body is NOT JSON, retry up to 3 times
# with a short back-off. Everything else passes through untouched, so real
# JSON errors (wrong password, account disabled, ...) are never retried.
# Each failed attempt is logged under the tag "NRFix" (status, Content-Type,
# first 256 chars of the body). Request bodies / credentials are never logged.

.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method

.method private static isTarget(Lokhttp3/Request;)Z
    .locals 2

    invoke-virtual {p0}, Lokhttp3/Request;->url()Lokhttp3/HttpUrl;
    move-result-object v0

    invoke-virtual {v0}, Lokhttp3/HttpUrl;->encodedPath()Ljava/lang/String;
    move-result-object v0

    const-string v1, "/auth/login"

    invoke-virtual {v0, v1}, Ljava/lang/String;->endsWith(Ljava/lang/String;)Z
    move-result v1

    if-nez v1, :is_target

    const-string v1, "/config"

    invoke-virtual {v0, v1}, Ljava/lang/String;->endsWith(Ljava/lang/String;)Z
    move-result v1

    if-eqz v1, :not_target

    :is_target
    const/4 v0, 0x1

    return v0

    :not_target
    const/4 v0, 0x0

    return v0
.end method

.method private static isRetryable(I)Z
    .locals 1

    const/16 v0, 0x198

    if-eq p0, v0, :retryable

    const/16 v0, 0x1ad

    if-eq p0, v0, :retryable

    const/16 v0, 0x1f4

    if-lt p0, v0, :not_retryable

    const/16 v0, 0x258

    if-ge p0, v0, :not_retryable

    :retryable
    const/4 v0, 0x1

    return v0

    :not_retryable
    const/4 v0, 0x0

    return v0
.end method

.method private static isJson(Lokhttp3/Response;)Z
    .locals 2

    const-string v0, "Content-Type"

    invoke-virtual {p0, v0}, Lokhttp3/Response;->header(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0

    if-nez v0, :has_type

    const/4 v0, 0x0

    return v0

    :has_type
    const-string v1, "json"

    invoke-virtual {v0, v1}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z
    move-result v0

    return v0
.end method

.method private static snippet(Lokhttp3/Response;)Ljava/lang/String;
    .locals 3

    :try_start_0
    const-wide/16 v0, 0x100

    invoke-virtual {p0, v0, v1}, Lokhttp3/Response;->peekBody(J)Lokhttp3/ResponseBody;
    move-result-object v0

    invoke-virtual {v0}, Lokhttp3/ResponseBody;->string()Ljava/lang/String;
    move-result-object v0
    :try_end_0
    .catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :catch_0

    const-string v1, "\n"

    const-string v2, " "

    invoke-virtual {v0, v1, v2}, Ljava/lang/String;->replace(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;
    move-result-object v0

    return-object v0

    :catch_0
    move-exception v0

    const-string v0, ""

    return-object v0
.end method

.method private static log(Lokhttp3/Request;Lokhttp3/Response;I)V
    .locals 2

    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    const-string v1, "attempt "

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v0, p2}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    const-string v1, " "

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {p0}, Lokhttp3/Request;->method()Ljava/lang/String;
    move-result-object v1

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string v1, " "

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {p0}, Lokhttp3/Request;->url()Lokhttp3/HttpUrl;
    move-result-object v1

    invoke-virtual {v1}, Lokhttp3/HttpUrl;->encodedPath()Ljava/lang/String;
    move-result-object v1

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string v1, " -> HTTP "

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {p1}, Lokhttp3/Response;->code()I
    move-result v1

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    const-string v1, " content-type="

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string v1, "Content-Type"

    invoke-virtual {p1, v1}, Lokhttp3/Response;->header(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v1

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string v1, " body="

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-static {p1}, Lfix/nr/RetryInterceptor;->snippet(Lokhttp3/Response;)Ljava/lang/String;
    move-result-object v1

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0

    const-string v1, "NRFix"

    invoke-static {v1, v0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    return-void
.end method

.method public intercept(Lokhttp3/Interceptor$Chain;)Lokhttp3/Response;
    .locals 8

    invoke-interface {p1}, Lokhttp3/Interceptor$Chain;->request()Lokhttp3/Request;
    move-result-object v0

    invoke-static {v0}, Lfix/nr/RetryInterceptor;->isTarget(Lokhttp3/Request;)Z
    move-result v1

    if-nez v1, :retry_mode

    invoke-interface {p1, v0}, Lokhttp3/Interceptor$Chain;->proceed(Lokhttp3/Request;)Lokhttp3/Response;
    move-result-object v0

    return-object v0

    :retry_mode
    const/4 v1, 0x1

    :loop
    invoke-interface {p1, v0}, Lokhttp3/Interceptor$Chain;->proceed(Lokhttp3/Request;)Lokhttp3/Response;
    move-result-object v2

    invoke-virtual {v2}, Lokhttp3/Response;->code()I
    move-result v3

    invoke-static {v3}, Lfix/nr/RetryInterceptor;->isRetryable(I)Z
    move-result v4

    if-eqz v4, :done

    invoke-static {v2}, Lfix/nr/RetryInterceptor;->isJson(Lokhttp3/Response;)Z
    move-result v4

    if-nez v4, :done

    invoke-static {v0, v2, v1}, Lfix/nr/RetryInterceptor;->log(Lokhttp3/Request;Lokhttp3/Response;I)V

    const/4 v4, 0x3

    if-ge v1, v4, :done

    invoke-virtual {v2}, Lokhttp3/Response;->close()V

    int-to-long v4, v1

    const-wide/16 v6, 0x258

    mul-long/2addr v4, v6

    :try_start_0
    invoke-static {v4, v5}, Ljava/lang/Thread;->sleep(J)V
    :try_end_0
    .catch Ljava/lang/InterruptedException; {:try_start_0 .. :try_end_0} :catch_0

    add-int/lit8 v1, v1, 0x1

    goto :loop

    :catch_0
    move-exception v4

    invoke-static {}, Ljava/lang/Thread;->currentThread()Ljava/lang/Thread;
    move-result-object v4

    invoke-virtual {v4}, Ljava/lang/Thread;->interrupt()V

    new-instance v4, Ljava/io/IOException;

    const-string v5, "Interrupted during retry backoff"

    invoke-direct {v4, v5}, Ljava/io/IOException;-><init>(Ljava/lang/String;)V

    throw v4

    :done
    return-object v2
.end method
