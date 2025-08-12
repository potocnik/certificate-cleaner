using System.Security.Principal;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Web.Administration;

class Program
{
    static void Main(string[] args)
    {
        if (!IsAdministrator())
        {
            Console.WriteLine("This application must be run with administrator privileges to access IIS configuration and the certificate store.");
            Console.WriteLine("Please run the application as an administrator and try again.");
            Console.WriteLine("\nPress any key to exit...");
            Console.ReadKey();
            return;
        }

        Console.WriteLine("Starting certificate usage analysis for IIS...");

        try
        {
            var allCertificates = new Dictionary<string, X509Certificate2>();
            using (var store = new X509Store(StoreName.My, StoreLocation.LocalMachine))
            {
                store.Open(OpenFlags.ReadOnly);
                foreach (var cert in store.Certificates)
                {
                    allCertificates[cert.Thumbprint.ToUpper()] = cert;
                }
                store.Close();
            }

            Console.WriteLine($"Found {allCertificates.Count} certificates in the Local Machine store.");

            var usedThumbprints = new HashSet<string>();
            using (var serverManager = new ServerManager())
            {
                foreach (var site in serverManager.Sites)
                {
                    foreach (var binding in site.Bindings)
                    {
                        if (binding.Protocol.Equals("https", StringComparison.OrdinalIgnoreCase))
                        {
                            var thumbprint = BitConverter.ToString(binding.CertificateHash).Replace("-", "").ToUpper();
                            
                            usedThumbprints.Add(thumbprint);
                        }
                    }
                }
            }

            Console.WriteLine($"Found {usedThumbprints.Count} unique certificates used by IIS bindings.");

            var unusedCertificates = new List<X509Certificate2>();
            Console.WriteLine("\n--- Unused Certificates ---");
            bool foundUnused = false;
            foreach (var certEntry in allCertificates)
            {
                if (!usedThumbprints.Contains(certEntry.Key))
                {
                    var cert = certEntry.Value;
                    unusedCertificates.Add(cert);
                    Console.WriteLine($"\nThumbprint: {cert.Thumbprint}");
                    Console.WriteLine($"Subject:    {cert.Subject}");
                    Console.WriteLine($"Issuer:     {cert.Issuer}");
                    Console.WriteLine($"Valid From: {cert.NotBefore}");
                    Console.WriteLine($"Valid To:   {cert.NotAfter}");
                    foundUnused = true;
                }
            }

            if (!foundUnused)
            {
                Console.WriteLine("No unused certificates were found.");
            }
            else
            {
                Console.Write("\nDo you want to remove all unused certificates? (Y/N): ");
                string response = Console.ReadLine()?.ToLower() ?? "n";
                if (response == "y")
                    RemoveUnusedCertificates(unusedCertificates);
                else
                    Console.WriteLine("Certificate removal aborted by user.");
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"An error occurred: {ex.Message}");
            Console.WriteLine("Ensure you are running this application with Administrator privileges.");
        }

        Console.WriteLine("\nPress any key to exit...");
        Console.ReadKey();
    }

    private static bool IsAdministrator()
    {
#pragma warning disable CA1416 // Validate platform compatibility
        var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
#pragma warning restore CA1416 // Validate platform compatibility
    }
    
    private static void RemoveUnusedCertificates(List<X509Certificate2> certificates)
    {
        Console.WriteLine("\n--- Starting Certificate Removal ---");
        var removedCertificates = new List<string>();
        var failedCertificates = new Dictionary<string, string>();

        using (var store = new X509Store(StoreName.My, StoreLocation.LocalMachine))
        {
            try
            {
                store.Open(OpenFlags.ReadWrite);
                foreach (var cert in certificates)
                {
                    try
                    {
                        store.Remove(cert);
                        removedCertificates.Add(cert.Thumbprint);
                        Console.WriteLine($"Successfully removed certificate with thumbprint: {cert.Thumbprint}");
                    }
                    catch (Exception ex)
                    {
                        failedCertificates[cert.Thumbprint] = ex.Message;
                        Console.WriteLine($"Failed to remove certificate with thumbprint: {cert.Thumbprint}. Error: {ex.Message}");
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"An error occurred while opening the certificate store: {ex.Message}");
                return;
            }
            finally
            {
                store.Close();
            }
        }
        
        Console.WriteLine("\n--- Removal Summary ---");
        Console.WriteLine($"Total certificates to remove: {certificates.Count}");
        Console.WriteLine($"Successfully removed: {removedCertificates.Count}");
        if (removedCertificates.Any())
        {
            Console.WriteLine("Removed Certificates:");
            foreach (var thumbprint in removedCertificates)
            {
                Console.WriteLine($"- {thumbprint}");
            }
        }
        
        Console.WriteLine($"Failed to remove: {failedCertificates.Count}");
        if (failedCertificates.Any())
        {
            Console.WriteLine("Failed Certificates:");
            foreach (var failEntry in failedCertificates)
            {
                Console.WriteLine($"- Thumbprint: {failEntry.Key}, Reason: {failEntry.Value}");
            }
        }
    }
}
