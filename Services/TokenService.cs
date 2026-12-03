using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AspNet2FaAuth.Services;

public interface ITokenService
{
    string GenerateShortTwoFactorToken(string userId);
    string? ValidateShortTwoFactorToken(string token);
    string GenerateAccessToken(AppUser user);
}

public class TokenService(IConfiguration configuration) : ITokenService
{
    private readonly string _issuer = configuration["Jwt:Issuer"]!;
    private readonly string _audience = configuration["Jwt:Audience"]!;
    private readonly SymmetricSecurityKey _signingKey =
        new(Encoding.UTF8.GetBytes(configuration["Jwt:Key"]!));
    private readonly int _accessMinutes = int.Parse(configuration["Jwt:AccessTokenMinutes"] ?? "30");
    private readonly int _twoFactorMinutes = int.Parse(configuration["Jwt:TwoFactorTokenMinutes"] ?? "3");

    public string GenerateShortTwoFactorToken(string userId)
    {
        var claims = new Dictionary<string, object>
        {
            [JwtRegisteredClaimNames.Sub] = userId,
            ["purpose"] = "2fa_challenge"
        };

        return CreateJwt(claims, TimeSpan.FromMinutes(_twoFactorMinutes));
    }

public string? ValidateShortTwoFactorToken(string token)
    {
        var handler = new JsonWebTokenHandler
        {
            MapInboundClaims = false
        };

        var validationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = _issuer,
            ValidateAudience = true,
            ValidAudience = _audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = _signingKey,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(10)
        };

        var result = handler.ValidateTokenAsync(token, validationParameters).GetAwaiter().GetResult();

        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt ||
            !jwt.Alg.Equals(SecurityAlgorithms.HmacSha256, StringComparison.InvariantCultureIgnoreCase))
        {
            Console.WriteLine($"JWT ERROR: {result.Exception?.Message}");
            return null;
        }

        if (!result.Claims.TryGetValue("purpose", out var purpose) || purpose?.ToString() != "2fa_challenge")
            return null;

        return result.Claims.TryGetValue(JwtRegisteredClaimNames.Sub, out var sub)
            ? sub?.ToString()
            : null;
    }

    public string GenerateAccessToken(AppUser user)
    {
        var claims = new Dictionary<string, object>
        {
            [JwtRegisteredClaimNames.Sub] = user.Id,
            [JwtRegisteredClaimNames.Email] = user.Email ?? string.Empty,
            ["name"] = user.FullName,
            ["purpose"] = "access"
        };

        return CreateJwt(claims, TimeSpan.FromMinutes(_accessMinutes));
    }

    private string CreateJwt(IDictionary<string, object> claims, TimeSpan lifetime)
    {
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = _issuer,
            Audience = _audience,
            Claims = claims,
            Expires = DateTime.UtcNow.Add(lifetime),
            SigningCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.HmacSha256)
        };

        return new JsonWebTokenHandler().CreateToken(descriptor);
    }
}