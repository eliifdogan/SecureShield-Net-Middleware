var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// Middleware'i kullanıma alıyoruz
app.UseMiddleware<SecurityMiddleware>();

app.MapGet("/", () => "API is secure and running!");
app.MapPost("/data", () => "Data received safely!");

app.Run();