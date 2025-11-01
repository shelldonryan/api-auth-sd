namespace api_auth_sd.Util
{
    public static class SendEmail
    {
        public static void Send(string to, string subject, string body)
        {
            Console.WriteLine($"Sending email to: {to}\nSubject: {subject}\nBody: {body}");
        }
    }
}
