using Microsoft.OpenApi.Models;
using StackExchange.Redis;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddMemoryCache();
builder.Services.AddControllers();

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.AddSecurityDefinition("CustomAuthHeader", new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.ApiKey,
        In = ParameterLocation.Header,
        Description = "Insira o seu token de autorização incluindo o prefixo 'SDWork '"
    });

    options.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        {
            new OpenApiSecurityScheme
            {
                Reference = new OpenApiReference
                {
                    Type = ReferenceType.SecurityScheme,
                    Id = "CustomAuthHeader"
                }
            },
            new string[] {}
        }
    });
});

builder.Services.AddSingleton<IConnectionMultiplexer>(sp => {
    string redisConnection = builder.Configuration.GetConnectionString("Redis")!;
    var config = ConfigurationOptions.Parse(redisConnection, true);
    config.ResolveDns = true;
    return ConnectionMultiplexer.Connect(config);
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();

app.UseAuthorization();

app.MapControllers();

app.Run();
