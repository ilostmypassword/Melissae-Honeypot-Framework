/*
 * First program of the decoys that a visitor can get a shell in.
 *
 * Docker runs a name server in each container, on 127.0.0.11: asked for the address
 * of a neighbour, it gives the name of the project, and it forwards the other
 * questions to the internet. Its answers are closed here, by a rule that a visitor
 * has no right to list, and the questions time out as behind any strict firewall.
 * The rights that this takes are then given up for good, and the decoy starts.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/capability.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#define TABLE "filter"
#define CHAIN "input"
#define DESTINATION 16	/* in an IPv4 header */

static union {
	struct nlmsghdr aligned;
	char bytes[2048];
} batch;
static size_t used;
static uint32_t sequence;

static void *
append(const void *data, size_t size)
{
	char *at = batch.bytes + used;

	if (data != NULL)
		memcpy(at, data, size);
	used += NLMSG_ALIGN(size);
	return at;
}

static struct nlattr *
open_attribute(uint16_t type)
{
	struct nlattr head = {.nla_len = 0, .nla_type = type};

	return append(&head, sizeof(head));
}

static void
close_attribute(struct nlattr *attribute)
{
	attribute->nla_len = (uint16_t)(batch.bytes + used - (char *)attribute);
}

static struct nlattr *
open_nested(uint16_t type)
{
	return open_attribute(type | NLA_F_NESTED);
}

static void
put(uint16_t type, const void *data, size_t size)
{
	struct nlattr *attribute = open_attribute(type);

	append(data, size);
	attribute->nla_len = (uint16_t)(sizeof(*attribute) + size);
}

static void
put_text(uint16_t type, const char *text)
{
	put(type, text, strlen(text) + 1);
}

static void
put_number(uint16_t type, uint32_t number)
{
	number = htonl(number);
	put(type, &number, sizeof(number));
}

static struct nlmsghdr *
open_message(uint16_t type, uint16_t flags, uint8_t family, uint16_t resource)
{
	struct nlmsghdr head = {.nlmsg_type = type, .nlmsg_flags = NLM_F_REQUEST | flags, .nlmsg_seq = sequence++};
	struct nfgenmsg general = {.nfgen_family = family, .version = NFNETLINK_V0, .res_id = htons(resource)};
	struct nlmsghdr *message = append(&head, sizeof(head));

	append(&general, sizeof(general));
	return message;
}

static void
close_message(struct nlmsghdr *message)
{
	message->nlmsg_len = (uint32_t)(batch.bytes + used - (char *)message);
}

static struct nlattr *
open_expression(const char *name, struct nlattr **element)
{
	*element = open_nested(NFTA_LIST_ELEM);
	put_text(NFTA_EXPR_NAME, name);
	return open_nested(NFTA_EXPR_DATA);
}

static void
write_rule(void)
{
	const uint16_t subsystem = NFNL_SUBSYS_NFTABLES << 8;
	struct nlmsghdr *message;
	struct nlattr *hook, *list, *element, *expression, *data, *verdict;
	uint32_t address = inet_addr("127.0.0.11");

	close_message(open_message(NFNL_MSG_BATCH_BEGIN, 0, AF_UNSPEC, NFNL_SUBSYS_NFTABLES));

	message = open_message(subsystem | NFT_MSG_NEWTABLE, NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, 0);
	put_text(NFTA_TABLE_NAME, TABLE);
	close_message(message);

	message = open_message(subsystem | NFT_MSG_NEWCHAIN, NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, 0);
	put_text(NFTA_CHAIN_TABLE, TABLE);
	put_text(NFTA_CHAIN_NAME, CHAIN);
	hook = open_nested(NFTA_CHAIN_HOOK);
	put_number(NFTA_HOOK_HOOKNUM, NF_INET_LOCAL_IN);
	put_number(NFTA_HOOK_PRIORITY, 0);
	close_attribute(hook);
	put_number(NFTA_CHAIN_POLICY, NF_ACCEPT);
	put_text(NFTA_CHAIN_TYPE, "filter");
	close_message(message);

	message = open_message(subsystem | NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK, NFPROTO_IPV4, 0);
	put_text(NFTA_RULE_TABLE, TABLE);
	put_text(NFTA_RULE_CHAIN, CHAIN);
	list = open_nested(NFTA_RULE_EXPRESSIONS);

	expression = open_expression("payload", &element);
	put_number(NFTA_PAYLOAD_DREG, NFT_REG_1);
	put_number(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER);
	put_number(NFTA_PAYLOAD_OFFSET, DESTINATION);
	put_number(NFTA_PAYLOAD_LEN, sizeof(address));
	close_attribute(expression);
	close_attribute(element);

	expression = open_expression("cmp", &element);
	put_number(NFTA_CMP_SREG, NFT_REG_1);
	put_number(NFTA_CMP_OP, NFT_CMP_EQ);
	data = open_nested(NFTA_CMP_DATA);
	put(NFTA_DATA_VALUE, &address, sizeof(address));
	close_attribute(data);
	close_attribute(expression);
	close_attribute(element);

	expression = open_expression("immediate", &element);
	put_number(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
	data = open_nested(NFTA_IMMEDIATE_DATA);
	verdict = open_nested(NFTA_DATA_VERDICT);
	put_number(NFTA_VERDICT_CODE, NF_DROP);
	close_attribute(verdict);
	close_attribute(data);
	close_attribute(expression);
	close_attribute(element);

	close_attribute(list);
	close_message(message);

	close_message(open_message(NFNL_MSG_BATCH_END, 0, AF_UNSPEC, NFNL_SUBSYS_NFTABLES));
}

static int
close_name_server(void)
{
	struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
	struct timeval patience = {.tv_sec = 5};
	union {
		struct nlmsghdr aligned;
		char bytes[8192];
	} answer;
	int link, done = 0;

	link = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
	if (link < 0)
		return -1;
	setsockopt(link, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof(patience));
	write_rule();
	if (sendto(link, batch.bytes, used, 0, (struct sockaddr *)&kernel, sizeof(kernel)) < 0)
		return -1;
	while (done < 3) {
		ssize_t got = recv(link, answer.bytes, sizeof(answer), 0);
		struct nlmsghdr *head = &answer.aligned;

		if (got <= 0)
			return -1;
		for (; NLMSG_OK(head, got); head = NLMSG_NEXT(head, got)) {
			const struct nlmsgerr *result = NLMSG_DATA(head);

			if (head->nlmsg_type != NLMSG_ERROR)
				continue;
			if (result->error != 0) {
				errno = -result->error;
				return -1;
			}
			done++;
		}
	}
	close(link);
	return 0;
}

static int
give_up_rights(void)
{
	static const int rights[] = {CAP_NET_ADMIN, CAP_SETPCAP};
	struct __user_cap_header_struct head = {.version = _LINUX_CAPABILITY_VERSION_3};
	struct __user_cap_data_struct sets[2];
	size_t i;

	for (i = 0; i < sizeof(rights) / sizeof(*rights); i++)
		if (prctl(PR_CAPBSET_READ, rights[i]) == 1 && prctl(PR_CAPBSET_DROP, rights[i]) != 0)
			return -1;
	if (syscall(SYS_capget, &head, sets) != 0)
		return -1;
	for (i = 0; i < sizeof(rights) / sizeof(*rights); i++) {
		sets[0].effective &= ~(1u << rights[i]);
		sets[0].permitted &= ~(1u << rights[i]);
		sets[0].inheritable &= ~(1u << rights[i]);
	}
	return (int)syscall(SYS_capset, &head, sets);
}

int
main(int argc, char **argv)
{
	if (argc < 2) {
		fputs("usage: init program [arguments]\n", stderr);
		return 2;
	}
	if (close_name_server() != 0)
		perror("init: name server left open");
	/* Without this the visitor could undo the rule, and much more */
	if (give_up_rights() != 0) {
		perror("init: capabilities");
		return 1;
	}
	execvp(argv[1], argv + 1);
	perror(argv[1]);
	return 127;
}
