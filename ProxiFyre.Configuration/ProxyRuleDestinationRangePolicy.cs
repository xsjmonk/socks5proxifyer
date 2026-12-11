using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace ProxiFyre.Configuration
{
    /// <summary>
    /// Copies configured destination ranges while preserving their configured values.
    /// </summary>
    internal static class ProxyRuleDestinationRangePolicy
    {
        public static bool IsValid(string cidr)
        {
            string reason;
            return TryValidate(cidr, out reason);
        }

        public static bool TryValidate(string cidr, out string reason)
        {
            reason = null;
            if (string.IsNullOrEmpty(cidr))
            {
                reason = "must be an IPv4 CIDR such as 192.168.100.0/24";
                return false;
            }

            var separator = cidr.IndexOf('/');
            if (separator <= 0 || separator != cidr.LastIndexOf('/') || separator == cidr.Length - 1)
            {
                reason = "must include an IPv4 address and prefix length";
                return false;
            }

            IPAddress address;
            if (!IPAddress.TryParse(cidr.Substring(0, separator), out address) ||
                address.AddressFamily != AddressFamily.InterNetwork)
            {
                reason = "must contain a valid IPv4 address";
                return false;
            }

            int prefixLength;
            if (!int.TryParse(
                    cidr.Substring(separator + 1),
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out prefixLength) ||
                prefixLength < 0 ||
                prefixLength > 32)
            {
                reason = "must use an IPv4 prefix length from /0 through /32";
                return false;
            }

            return true;
        }

        public static List<string> Copy(IList<string> ipRanges)
        {
            if (ipRanges == null)
                return null;

            return new List<string>(ipRanges);
        }

        /// <summary>
        /// Reports every invalid ipRanges entry of a rule as IP_RANGE_INVALID. Called from the shared
        /// validator so the fork's range rules stay in this file and do not add lines to the shared code.
        /// </summary>
        public static void ValidateRanges(
            IList<string> ipRanges,
            string prefix,
            int? ruleIndex,
            ICollection<ValidationIssue> issues)
        {
            if (ipRanges == null)
                return;

            for (var rangeIndex = 0; rangeIndex < ipRanges.Count; rangeIndex++)
            {
                string reason;
                if (!TryValidate(ipRanges[rangeIndex], out reason))
                {
                    issues.Add(new ValidationIssue(
                        ValidationSeverity.Error,
                        "IP_RANGE_INVALID",
                        "The destination range " + reason + ".",
                        prefix + ".ipRanges[" + rangeIndex + "]",
                        ruleIndex));
                }
            }
        }

        /// <summary>
        /// Warns when includeChildren is on for a rule that also has ipRanges. The ranges apply only to the
        /// applications named in the rule, so a child process that inherits the proxy has none of its own.
        /// </summary>
        public static void WarnIfIncludeChildrenIgnoresRanges(
            IList<string> ipRanges,
            bool ruleEnabled,
            string path,
            int? ruleIndex,
            ICollection<ValidationIssue> issues)
        {
            if (!ruleEnabled || ipRanges == null || !ipRanges.Any(range => !string.IsNullOrWhiteSpace(range)))
                return;

            issues.Add(new ValidationIssue(
                ValidationSeverity.Warning,
                "INCLUDE_CHILDREN_IP_RANGES_NOT_INHERITED",
                "ipRanges restrict only the applications named in this rule. A child process inherits the proxy " +
                "through includeChildren but has no destination ranges of its own, so it uses this proxy for every " +
                "destination. To restrict it too, list the child process in appNames.",
                path,
                ruleIndex));
        }
    }
}
