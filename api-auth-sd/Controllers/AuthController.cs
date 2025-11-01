using System.ComponentModel.DataAnnotations;
using Microsoft.Data.SqlClient;
using System.Text;
using api_auth_sd.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Memory;
using StackExchange.Redis;
using api_auth_sd.Util;

namespace api_auth_sd.Controllers
{
    [Route("api/v1/[controller]")]
    [ApiController]
    public class AuthController : ControllerBase
    {
        private string connectionString = "Data Source=(localdb)\\MSSQLLocalDB;Initial Catalog=auth_sd_db;Integrated Security=True;";
        private string codeOpKey = "code_op_key_";
        private readonly IMemoryCache _cache;
        private readonly IDatabase _redis;
        private readonly string _secretKey;

        private readonly int _trottleThreshold = 3;
        private readonly int _maxAttempts = 3;
        private readonly TimeSpan _blockDuration = TimeSpan.FromMinutes(10);

        public AuthController(IMemoryCache cache, IConnectionMultiplexer redis, IConfiguration config)
        {
            _cache = cache;
            _redis = redis.GetDatabase();
            _secretKey = config.GetValue<string>("AppSettings:SecretKey")!;
        }

        [HttpPost("signup")]
        public IActionResult SignUp([FromBody] RegisterRequest request)
        {
            if (string.IsNullOrWhiteSpace(request.Username) ||
            string.IsNullOrWhiteSpace(request.Email) ||
            string.IsNullOrWhiteSpace(request.Password) ||
            string.IsNullOrWhiteSpace(request.DocNumber))
            {
                return BadRequest(new { message = "Username, Email, Password e DocNumber são obrigatórios." });
            }

            string dataToEncode = $"{request.Email}:{request.DocNumber}";
            var dataBytes = Encoding.UTF8.GetBytes(dataToEncode);
            string tokenValue = Convert.ToBase64String(dataBytes);
            string encryptedToken = EncryptData.Encrypt(tokenValue, _secretKey);

            using (SqlConnection connection = new SqlConnection(connectionString))
            {
                connection.Open();

                using (SqlTransaction transaction = connection.BeginTransaction())
                {
                    try
                    {
                        int userId;

                        using (SqlCommand command = new SqlCommand(
                            "INSERT INTO [user] (email, doc_number, [password], username, full_name, loggedin, created_at, updated_at) " +
                            "OUTPUT INSERTED.id " +
                            "VALUES (@Email, @DocNumber, @Password, @Username, @FullName, @LoggedIn, GETDATE(), GETDATE())", connection, transaction))
                        {
                            command.Parameters.AddWithValue("@Username", request.Username);
                            command.Parameters.AddWithValue("@DocNumber", request.DocNumber);
                            command.Parameters.AddWithValue("@Email", request.Email);
                            command.Parameters.AddWithValue("@Password", request.Password);
                            command.Parameters.AddWithValue("@FullName", request.FullName ?? (object)DBNull.Value);
                            command.Parameters.AddWithValue("@LoggedIn", request.LoggedIn);
                            userId = (int)command.ExecuteScalar();
                        }

                        using (SqlCommand command = new SqlCommand(
                            "INSERT INTO Token (id_user, token, created_at) " +
                            "VALUES (@IdUser, @TokenValue, GETDATE())", connection, transaction))
                        {
                            command.Parameters.AddWithValue("@IdUser", userId);
                            command.Parameters.AddWithValue("@TokenValue", encryptedToken);
                            command.ExecuteNonQuery();
                        }

                        transaction.Commit();
                        return Ok(new { message = "Usuário Cadastrado com sucesso", token = encryptedToken });
                    }
                    catch (Exception ex)
                    {
                        transaction.Rollback();
                        return StatusCode(500, new { message = "Ocorreu um erro inesperado.", error = ex.Message });
                    }
                }
            }
        }

        [HttpPost("login")]
        public IActionResult login([FromBody] LoginRequest credentials)
        {
            string? ipProxy = HttpContext.Request.Headers["X-Forwarded-For"].FirstOrDefault();
            string? ip = ipProxy ?? HttpContext.Connection.RemoteIpAddress?.ToString();
            if (string.IsNullOrEmpty(ip))
            {
                return BadRequest(new { message = "Endereço IP não encontrado" });
            }

            string blockKey = $"block_{ipProxy ?? ip}";
            string attemptKey = $"attempts_{ipProxy ?? ip}";

            if (_redis.KeyExists(blockKey))
            {
                return StatusCode(429, new { message = "Usuário bloqueado" });
            }

            if (credentials == null ||
            string.IsNullOrWhiteSpace(credentials.Email) ||
            string.IsNullOrWhiteSpace(credentials.Password))
            {   
                return BadRequest(new { message = "Email e Senha são obrigatórios." });
            }

            string? docNumber;
            int userId;
            using (SqlConnection connection = new SqlConnection(connectionString))
            {
                try
                {
                    connection.Open();

                    using (SqlCommand command = new SqlCommand(
                        "SELECT id, doc_number FROM [user] WHERE email = @Email AND [password] = @Password", connection))
                    {
                        command.Parameters.AddWithValue("@Email", credentials.Email);
                        command.Parameters.AddWithValue("@Password", credentials.Password);

                        using (SqlDataReader reader = command.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                userId = (int)reader["id"];
                                docNumber = reader["doc_number"].ToString();
                            } else
                            {
                                long newAttemptCount = _redis.StringIncrement(attemptKey);
                                if (newAttemptCount >= _maxAttempts)
                                {
                                    _redis.StringSet(blockKey, true, _blockDuration);
                                    _redis.KeyDelete(attemptKey);
                                }
                                else
                                {
                                    _redis.KeyExpire(attemptKey, _blockDuration);
                                }
                                return Unauthorized(new { message = "Credenciais inválidas" });
                            }
                        }
                    }

                    string? token = null;
                    using (SqlCommand tokenCmd = new SqlCommand("SELECT token FROM token WHERE id_user = @IdUser", connection))
                    {
                        tokenCmd.Parameters.AddWithValue("@IdUser", userId);
                        object result = tokenCmd.ExecuteScalar();
                        if (result != null && result != DBNull.Value)
                        {
                            token = result.ToString();
                        }
                    }

                    if (string.IsNullOrEmpty(token))
                    {
                        string dataToEncode = $"{credentials.Email}:{docNumber}";
                        var dataBytes = Encoding.UTF8.GetBytes(dataToEncode);
                        string tokenValue = Convert.ToBase64String(dataBytes);
                        token = EncryptData.Encrypt(tokenValue, _secretKey);

                        using (SqlCommand insertTokenCmd = new SqlCommand(
                            "INSERT INTO Token (id_user, token, created_at) VALUES (@IdUser, @TokenValue, GETDATE())", connection))
                        {
                            insertTokenCmd.Parameters.AddWithValue("@IdUser", userId);
                            insertTokenCmd.Parameters.AddWithValue("@TokenValue", token);
                            insertTokenCmd.ExecuteNonQuery();
                        }
                    }

                    _cache.Remove(attemptKey);

                    return Ok(new { message = "Usuário logado com sucesso", token });

                }
                catch (Exception ex)
                {
                    Console.WriteLine(ex.StackTrace);
                    return StatusCode(500, new { message = "Erro interno do servidor." });
                }
            }
        }

        [HttpPost("logout")]
        public IActionResult logout()
        {
            string tokenValue;

            try
            {
                if (!Request.Headers.TryGetValue("Authorization", out var authHeaderValues))
                {
                    return BadRequest(new { message = "Token de autorização ausente." });
                }

                string authHeader = authHeaderValues.ToString();

                if (string.IsNullOrEmpty(authHeader) || !authHeader.StartsWith("SDWork "))
                {
                    return BadRequest(new { message = "Formato de autorização inválido. Esperado 'SDWork [token]'." });
                }

                tokenValue = authHeader.Substring("SDWork ".Length).Trim();

                if (string.IsNullOrEmpty(tokenValue))
                {
                    return BadRequest(new { message = "Token ausente." });
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine(ex.StackTrace);
                return BadRequest(new { message = "Erro ao processar o header de autorização." });
            }

            int rowsAffected = 0;

            using (SqlConnection connection = new SqlConnection(connectionString))
            {
                using (SqlCommand command = new SqlCommand("DELETE FROM token WHERE token = @TokenValue", connection))
                {
                    command.Parameters.AddWithValue("@TokenValue", tokenValue);

                    try
                    {
                        connection.Open();
                        rowsAffected = command.ExecuteNonQuery();
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine(ex.StackTrace);
                        return StatusCode(500, new { message = "Erro interno do servidor." });
                    }
                }
            }

            if (rowsAffected == 0)
            {
                return NotFound(new { message = "Token inválido ou não encontrado." });
            }

            return Ok(new { message = "Usuário deslogado com sucesso." });
        }

        [HttpPost("esqueceu-senha")]
        public IActionResult esqueceuSenha([FromBody] ForgotPasswordRequest request)
        {
            if (string.IsNullOrWhiteSpace(request.Email)) {
                return BadRequest(new {message = "Email é obrigatório." });
            }

            bool emailExists = false;
            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                string query = "SELECT email FROM [User] WHERE email = @Email";
                using (SqlCommand sqlCommand = new SqlCommand(query, conn))
                {
                    sqlCommand.Parameters.AddWithValue("@Email", request.Email);

                    try
                    {
                        conn.Open();
                        object result = sqlCommand.ExecuteScalar();

                        if (result != null && result != DBNull.Value)
                        {
                            emailExists = true;
                        }
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine(ex.StackTrace);
                        return StatusCode(500, new { message = "Erro interno do servidor." });
                    }
                }
            }

            if(emailExists)
            {
                string resetCode = new Random().Next(100000, 999999).ToString();
                _redis.StringSet(codeOpKey + request.Email, resetCode, TimeSpan.FromMinutes(15));
                SendEmail.Send(request.Email, "Código de recuperação de senha", $"Seu código de recuperação de senha é: {resetCode}");
            }

            return Ok(new {message = "Se houver uma conta associada à esse email, será enviado um código de verificação para recuperar senha"});
        }

        [HttpPost("recuperar-senha")]
        public IActionResult recuperarSenha([FromBody] ResetPasswordRequest request)
        {
            if (string.IsNullOrWhiteSpace(request.Email))
            {
                return BadRequest(new { message = "Email é obrigatório." });
            }

            if (string.IsNullOrWhiteSpace(request.NewPassword))
            {
                return BadRequest(new { message = "Nova senha é obrigatória." });
            }

            if (string.IsNullOrWhiteSpace(request.Code))
            {
                return BadRequest(new { message = "Código enviado no email é obrigatório." });
            }

            RedisValue code = _redis.StringGet(codeOpKey + request.Email);

            if (!code.HasValue || code.ToString() != request.Code)
            {
                return BadRequest(new { message = "Código inválido ou expirado." });
            }

            User user;
            int userId = 0;
            int rowsAffected = 0;
            string token = "";
            using (SqlConnection connection = new SqlConnection(connectionString))
            {
                connection.Open();

                using (SqlTransaction transaction = connection.BeginTransaction())
                {
                    try
                    { 
                        using (SqlCommand command2 = new SqlCommand("SELECT id, doc_number FROM [user] WHERE email = @Email", connection, transaction))
                        {
                            command2.Parameters.AddWithValue("@Email", request.Email);
                            using (SqlDataReader reader = command2.ExecuteReader())
                            {
                                if (reader.Read())
                                {
                                    user = new User
                                    {
                                        Id = (int)reader["id"],
                                        DocNumber = reader["doc_number"].ToString() ?? ""
                                    };
                                }
                                else
                                {
                                    return NotFound(new { message = "Usuário não encontrado." });
                                }
                            }
                        }

                        using (SqlCommand command = new SqlCommand("UPDATE [user] SET [password] = @NewPassword, updated_at = GETDATE() WHERE email = @Email", connection, transaction))
                        {
                            command.Parameters.AddWithValue("@NewPassword", request.NewPassword);
                            command.Parameters.AddWithValue("@Email", request.Email);

                            object result = command.ExecuteScalar();

                            rowsAffected = command.ExecuteNonQuery();
                            if (rowsAffected == 0)
                            {
                                transaction.Rollback();
                                return NotFound(new { message = "Usuário não encontrado ou dados não alterados." });
                            }
                        }

                        string dataToEncode = $"{request.Email}:{user.DocNumber}";
                        var dataBytes = Encoding.UTF8.GetBytes(dataToEncode);
                        string tokenValue = Convert.ToBase64String(dataBytes);
                        token = EncryptData.Encrypt(tokenValue, _secretKey);

                        transaction.Commit();
                    }
                    catch (Exception ex)
                    {
                        transaction.Rollback();
                        Console.WriteLine(ex.StackTrace);
                        return StatusCode(500, new { message = "Erro interno do servidor." });
                    }
                }
            }
            return Ok(new { message = "Senha recuperada com sucesso", token });
        }

        [HttpGet("me")]
        public IActionResult GetMyData()
        {
            string tokenValue;

            try
            {
                if (!Request.Headers.TryGetValue("Authorization", out var authHeaderValues))
                {
                    return BadRequest(new { message = "Token de autorização ausente." });
                }

                string? authHeader = authHeaderValues.FirstOrDefault();
                if (string.IsNullOrEmpty(authHeader) || !authHeader.StartsWith("SDWork "))
                {
                    return BadRequest(new { message = "Formato de autorização inválido. Esperado 'SDWork [token]'." });
                }

                tokenValue = authHeader.Substring("SDWork ".Length).Trim();
                if (string.IsNullOrEmpty(tokenValue))
                {
                    return BadRequest(new { message = "Token ausente." });
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine(ex.StackTrace);
                return BadRequest(new { message = "Erro ao processar o header" });
            }

            User user = new();
            bool userFound = false;
            string trottleKey = $"trottle_me_{tokenValue}";
            long currentRequests = _redis.StringIncrement(trottleKey);

            if (currentRequests == 1)
            {
                _redis.KeyExpire(trottleKey, TimeSpan.FromMinutes(1));
            }

            if (currentRequests > _trottleThreshold)
            {
                return StatusCode(429, new { message = "Muitas requisições. Tente novamente mais tarde." });
            }

            using (SqlConnection connection = new SqlConnection(connectionString))
            {
                connection.Open();

                using (SqlCommand command = new SqlCommand("SELECT u.id, u.email, u.doc_number, u.username, u.full_name, u.loggedin, u.created_at, u.updated_at FROM [user] AS u INNER JOIN token AS t ON u.id = t.id_user WHERE t.token = @TokenValue", connection))
                {
                    command.Parameters.AddWithValue("@TokenValue", tokenValue);

                    try
                    {
                        using (SqlDataReader dataReader = command.ExecuteReader())
                        {
                            if (dataReader.Read())
                            {
                                user.Id = Convert.ToInt32(dataReader["id"]);
                                user.Email = dataReader["email"].ToString() ?? "";
                                user.DocNumber = dataReader["doc_number"].ToString() ?? "";
                                user.Username = dataReader["username"].ToString() ?? "";
                                user.FullName = dataReader["full_name"] == DBNull.Value ? null : dataReader["full_name"].ToString();
                                user.LoggedIn = Convert.ToBoolean(dataReader["loggedin"]);
                                user.CreatedAt = Convert.ToDateTime(dataReader["created_at"]);
                                user.UpdatedAt = Convert.ToDateTime(dataReader["updated_at"]);

                                userFound = true;
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine(ex.StackTrace);
                        return StatusCode(500, new { message = "Erro interno do servidor." });
                    }
                }
            }

            if (!userFound)
            {
                return Unauthorized(new { message = "Token inválido ou não encontrado." });
            }

            return Ok(new { message = "Dados do usuário", user });
        }
    }

    public class RegisterRequest
    {
        [Required]
        public string Email { get; set; } = string.Empty;
        
        [Required]
        public string Username { get; set; } = string.Empty;
        
        public string FullName { get; set; } = string.Empty;

        [Required]
        public string DocNumber { get; set; } = string.Empty;

        [Required]
        public bool LoggedIn { get; set; } = false;
        
        [Required]
        public string Password { get; set; } = string.Empty;
    }
    
    public class LoginRequest
    {
        [Required]
        public string Email { get; set; } = string.Empty;

        [Required]
        public string Password { get; set; } = string.Empty;
    }

    public class ResetPasswordRequest
    {
        [Required]
        public string Email { get; set; } = string.Empty;

        [Required]
        public string Code { get; set; } = string.Empty;

        [Required]
        public string NewPassword { get; set; } = string.Empty;
    }

    public class ForgotPasswordRequest
    {
        [Required]
        public string Email { get; set; } = string.Empty;
    }
}