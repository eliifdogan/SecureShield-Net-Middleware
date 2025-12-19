using Microsoft.AspNetCore.Http;
using System.Text.RegularExpressions;
using System.Text;

namespace SecureShield.Web;

public class SecurityMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<SecurityMiddleware> _logger;

    // Temel SQL Injection ve XSS kalıpları
    private readonly string _securityPattern = @"(SELECT|INSERT|UPDATE|DELETE|DROP|--|' OR '1'='1'|<script.*?>.*?</script>|javascript:|alert\()";

    public SecurityMiddleware(RequestDelegate next, ILogger<SecurityMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // 1. Query String Analizi
        var queryString = context.Request.QueryString.Value;
        if (!string.IsNullOrEmpty(queryString) && IsMalicious(queryString))
        {
            _logger.LogWarning($"[Security Alert] Suspicious Query String: {queryString} from IP: {context.Connection.RemoteIpAddress}");
            await BlockRequest(context, "Malicious activity detected in URL parameters.");
            return;
        }

        // 2. Body Analizi (Sadece POST ve PUT için)
        if (context.Request.Method == HttpMethods.Post || context.Request.Method == HttpMethods.Put)
        {
            context.Request.EnableBuffering();
            using var reader = new StreamReader(context.Request.Body, Encoding.UTF8, leaveOpen: true);
            var body = await reader.ReadToEndAsync();
            context.Request.Body.Position = 0;

            if (IsMalicious(body))
            {
                _logger.LogWarning($"[Security Alert] Suspicious Body content from IP: {context.Connection.RemoteIpAddress}");
                await BlockRequest(context, "Malicious activity detected in Request Body.");
                return;
            }
        }

        await _next(context);
    }

    private bool IsMalicious(string input) => Regex.IsMatch(input, _securityPattern, RegexOptions.IgnoreCase);

    private static async Task BlockRequest(HttpContext context, string message)
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsJsonAsync(new { 
            Status = "Blocked", 
            Message = message, 
            Timestamp = DateTime.UtcNow 
        });
    }
}