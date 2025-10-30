using System.ComponentModel.DataAnnotations;

namespace api_auth_sd.Models
{
    public class Token
    {
        [Key]
        [Required]
        public string TokenValue { get; set; } = string.Empty;

        [Required]
        public int UserId { get; set; }

        public DateTime createdAt { get; set; }
    }
}
