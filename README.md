## randsaddr: randomize network source address.

### What is it for?

randsaddr.so is `LD_PRELOAD` style object which hooks BSD networking syscalls to force an application to use random source address.
It does so to perform a source address randomization by calling an additional
`bind(2)` in process of establishing connection, but transparently for caller,
who didn't use `bind(2)` before (_most_ Unix network clients at the time of writing).
It is perfect to use in IPv6 networks, where `hostid` 64 bit part can be randomized
for reasons of non traceability, or when you have spare `/48` or more `netid` bits
available and you can randomize them for additional (pseudo)anonymity!

### Building

It shall be simple. Type `make`, the result pre-loadable object file is `randsaddr.so`.

You may want to install it on system into `/usr/lib` (or `/usr/lib64`, pick one) directory.

Just copy it there:

```
# su -
# cp randsaddr.so /usr/lib
```

### Usage

The `randsaddr.so` shared object must be loaded into your application address space:

```
$ LD_PRELOAD=/usr/lib/randsaddr.so your-app args etc.
```

If no `RANDSADDR` environment variable was passed, it will do nothing but act as a shim object.

To make it work as intended, `RANDSADDR` environment variable shall be set.

Syntax for `RANDSADDR` environment variable is:

_brief syntax_

```
RANDSADDR=SUBNET/PREFIX[,SUBNET/PREFIX,...]
```

_full syntax_

```
RANDSADDR=[random=FILE][maclist=FILE][[-][all,env,socket,bind,connect,send,sendto,sendmsg,eui64,reuseaddr,fullbytes,session[=refresh],same,file=FILE,disable=FILE:PASSWORD]][BEFWTU]SUBNET/PREFIX[#WEIGHT][%ADDRMOD][,SUBNET/PREFIX[#WEIGHT][%ADDRMOD]][,REMAP_SUBNET/PREFIX=MAPPED_SUBNET/PREFIX[#WEIGHT][%ADDRMOD]]
```
, where `SUBNET/PREFIX` takes a canonical CIDR IP address range syntax, like

```
192.0.2.0/24
```
for IPv4 (here `192.0.2.0` is SUBNET and `24` is PREFIX), or
```
2001:db8::/32
```
for IPv6 (here `2001:db8::` is SUBNET and `32` is PREFIX).

randsaddr then will pick a subnet from provided list randomly each time `connect(2)` (or other enabled syscall) is called, and make an random address out of it, then `bind(2)` it to a socket fd.

List of syscalls which `randsaddr.so` will control is given as comma separated list: `socket,bind,connect,send,sendto,sendmsg`.
If a single entry, e.g. `send` is prefixed with dash, like `-send`, it's usage will be disabled and forced to pass through.

Note that `socket` used with server daemons may produce their misbehavior!

`bind` call is special: it allows remapping of subnets an application tries to bind to transparently, say, to rebind IPv6 "any address" `::/128` to randomly generated address from `2001:db8:ffff:eeee:8:9::/96`, one can specify `::/128=2001:db8:ffff:eeee:8:9::/96`, or to exclude certain subnets from address space with `B` prefix flag (see below).

Each `SUBNET/PREFIX` can also be configured with it's prefix flags:

* `E`: make address look like eui64 address from specified subnet,
* `W`: whitelist (exclude) this subnet from broader subnet, say, `2001:db8:1::/48,W2001:db8:1:a::/64` will not produce addresses belonging to `2001:db8:1:a::/64` subnet at all,
* `B`: with `bind` call, do never allow this subnet to be bindable at all (this is littly different from `W`: it's scope is limited only to `bind` call),
* `F`: always fill address nibbles (never allow addressess like `2001:db8:0a:0d:fd00:1c::2` with multiple zero four bit groups to be generated)
* `T`: apply this subnet rule only to TCP sockets (NOTE that but if all rules fail, it bails out without randomizing)
* `U`: apply this subnet rule only to UDP sockets (NOTE that but if all rules fail, it bails out without randomizing)

### Subnet weights: bias random distribution among separate subnets

randsaddr now carries another tool to bias white noise random distribution between separate subnets.
Each SUBNET like `127.0.0.0/8` can be specified in extended form, like `127.0.0.0/8#10`.
Here, `#10` part is any nonzero unsigned integer capable of storing an 32 bit value to your liking.
For this mechanism to start working, you have to define weights for all your specified subnets.
The higher the number the higher chance of subnet holding it appear more rather than anothers.

Say, you want `127.0.0.0/16` to appear 80% often and `127.5.0.0/16` shall lurk around only on remaining 20%.

Here, you write the rule as: `127.0.0.0/16#80,127.5.0.0/16#20`.

The bigger weight number is the more precise selection with bias will be.
Anyway, the sum of all weights is calculated initially and against that sum
all comparisons are made. From the above example, total sum will be 100,
and if generated number doesn't match, it will be discarded.

This number of choice is restricted only by platform specific `size_t` holding capability.
Usually, it will be 32 bits long, or 4,2MM of size.

Warning: untagged subnets will interfere in this process because they are
bypass weight check mechanism. When configuring, ensure that all your subnets have
weights assigned if you willing to bias the choice done by randsaddr.

### Address modifiers

Address modifier, or `ADDRMOD`, is optional rule specifying how result address must be mangled. Each `ADDRMOD` starts with `%`, followed
by operator. There are currently three operators that can be used to mangle the result freely, and unlike traditional `eui64`,
they can freely manipulate every bit inside address:

* `&` or `N` performs logical AND of result with specified user mask,
* `|` or `O` performs logical OR of result with specified user mask,
* `^` or `X` performs XOR of result with specified user mask.
* `+` or `A` performs full address length addition with provided argument.

As an example, one can trim resulting IPv6 address just to random "start" address: `2001:db8:1::/48%&ffff:ffff:ffff:ffff::%|::1`, result
will keep random bits from 48th to 63th but strip everything from 64th, and finally will add `1` to end with `%|::1`.

There is no subtract operator. To subtract, carefully craft addition rule so it will overflow the address to the desired value.

_The syntax is ugly, I know._

### Examples

Suppose you have four `/60`'s available to play with,
(each allows 16 `/64` subnets, total 64, distributed),
and a Linux box (further examples will assume so):

```
2001:db8:7:4aa0::/60
2001:db8:7:7870::/60
2001:db8:a5:1200::/60
2001:db8:8:9e30::/60
```

1. You need to tell Linux kernel that it is possible to bind to any nonexistent
IP address on this box. Do so by enabling this feature:

```
# echo 1 > /proc/sys/net/ipv4/ip_nonlocal_bind
# echo 1 > /proc/sys/net/ipv6/ip_nonlocal_bind
```

2. You need to provide Linux kernel with a route that basically says that requested
address space is there in our control. Assuming example ranges above, do so by enabling this:

```
# ip -6 route add local 2001:db8:7:4aa0::/60 dev lo
# ip -6 route add local 2001:db8:7:7870::/60 dev lo
# ip -6 route add local 2001:db8:a5:1200::/60 dev lo
# ip -6 route add local 2001:db8:8:9e30::/60 dev lo
```

Above commands shall be run as superuser (hence `#` prompt).

3. You probably will need to do this on non-Ethernet (level3) interface. Ethernet will want your router
to map each address you've generated to MAC address of NIC, which is hardly achievable in a "normal" way.
A Wireguard, PP(T)P or GRETUN tunnel will work pretty well.
Most SLAAC setups (for IPv6) or Level2 (IPv4/ARP) will NOT work though.

Keep in mind: your OS must "write" packets to interface,
not "ask" your router about "am I allowed to send packet as `address` from `hwaddr`?".

4. Optionally, set up your iptables/nftables to allow these new ranges. This is out of
scope of this document, as your netfilter configurations may vary (or be absent).

5. Now the fun part. Any userspace (unprivileged) program now can call `bind(2)` to
ranges we defined and kernel will happily allow this, trying to communicate with
remote on behalf (of course if your netfilter configuration permits packet flow).

Before running application that does talk to IPv6 network, do this (assuming examples above):

```
export LD_PRELOAD=/usr/lib/randsaddr.so
export RANDSADDR="2001:db8:7:4aa0::/60,2001:db8:7:7870::/60,2001:db8:a5:1200::/60,2001:db8:8:9e30::/60"
```

Here, `LD_PRELOAD` instructs dynamic linker to override the `connect` function with ours from `randsaddr.so`.
Next, `RANDSADDR` is configuration environment variables which simply specifies subnet ranges which it can
randomize (assuming kernel already was prepared to do so with commands above).

Now run the application, and enjoy seeing it doing TCP/UDP traffic from randomized IPv6 addresses of your prefix(es).

### Making it permanent

Superuser privilege commands can be inserted into script like `/etc/rc.local` (your OS may define different location).

User commands to pre-load `randsaddr.so` must be performed from a shell, or from start-up script which may look like so:

```
#!/bin/sh
# Propagade this into children
export LD_PRELOAD=/usr/lib/randsaddr.so
export RANDSADDR="sendto,2001:db8:7:4aa0::/60,2001:db8:7:7870::/60,2001:db8:a5:1200::/60,2001:db8:8:9e30::/60"
exec your-app args etc. "${@}"
```

, and placing it alongside of original binary, placing it in place of original binary and renaming original binary ...
Unix offers so many opportunities, you've got the idea I hope.

### Additional options for RANDSADDR environment variable

Among SUBNET prefixes, these comma separated keywords can be passed:

* `-env` will erase contents of RANDSADDR environment variable after parsing it, whilst `env` will keep the contents intact (the default).
Hence, `-env` will make configuration for current process private, and it will not propagade into it's children.
It is useful for privacy concerns, like, running Tor or transmission daemon. Note that even if
`unsetenv(3)` is called after erasing environment variable, most libcs will not get `RANDSADDR` name get removed from environ.
This option is kinda incompatible with `file=` option below if you'll decide to enable back `RANDSADDR` envvar from file.
* `random=FILE` will add random source pointed to by `FILE`. For example, specifying `random=/dev/random` would increase amount
of true random data, from which addressess will be generated. The random source `/dev/urandom` is always used anyways, further
files only add random data to it. This option can be specified up to 8 times (enough for most applications).
* `reuseaddr` will enable `setsockopt(2)` `SO_REUSEADDR` option to specify that this address can be captured right now.
Most of the times this option is not needed at all. It might be a thing with IPv4.
* `eui64` will enable `E` prefix option for any IPv6 subnet.
* `maclist=FILE` (for eui64 option above) provide a custom override MAC address vendors list. Useful if you want to pretend to be Realtek.
* `fullbytes` will enable `F` prefix option for any subnet.
* `file=FILE` will open `FILE` into the process, read a one line from it and treat that line as new `RANDSADDR` configuration. Each time
that file content will change, randsaddr will reread the line and reinitialize internal configuration based on that line.
`RANDSADDR` environment variable then becomes unused. (please try not to enable it back if you used `-env` somewhere in between!)
Setting another `FILE` from file itself is not currently possible, but maybe subject to change in future.
If `FILE` does not exist yet, randsaddr will watch for it to appear and will perform actions above when it appears.
* `disable=FILE:PASSWORD` is used to (temporarily) disable randsaddr. If `FILE` exists, randsaddr will read its content and compare it with `PASSWORD`.
If both are matching, randsaddr will disable itself, becoming transparent to the application. Once `FILE` is gone, randsaddr will restore
its configuration by enabling itself back.
* `session[=refresh_interval]` forces randsaddr to generate only single random IP address at startup and never regenerate it after that.
Optional `refresh_interval` argument given in limited human readable relative time format such as `1m` or `24h` or simply in seconds tells randsaddr
to regenerate IP address only once between refresh intervals. It is useful with web browsers and Cloudflare.
Regeneration of IP addresses is applied separately to IPv4 and IPv6, including refresh interval.
* `same` will bind one subnet out of supplied subnets. Say, you have `RANDSADDR=127.0.0.0/16,127.12.0.0/16,127.89.0.0/16`,
then randsaddr will pick one of these three subnets, say, `127.89.0.0/16`, and use it as source of random address till the end of life of process.
* `all` just enables all the syscalls in a shim submodule. It is not about enabling every option somehow.
Hence, `-all` disables all the syscalls and lets you enable only subset of them manually.

Each keyword can be preceeded with dash symbol `-` to reverse it's effect.

### IPv4 compatibility

You probably don't own much of "real" IPv4 addresses today. (I did in 2026 tho)
But you might do. So IPv4 is also supported, and
you can mix IPv4 subnets with IPv6 ones in `RANDSADDR`. Otherwise, IPv4 shall be a fast no-op.

### Performance

In real life applications, randsaddr feels good and does not impact performance much.

Production code shall be always built without an `DEBUG` option.

### Static library

Among with `randsaddr.so` shared object, an `librandsaddr.a` is created, which contains code suitable for linking statically
when building programs from source code. Most libcs which can be linked statically will tolerate symbol overrides.

When building, specify additional `LDFLAGS` or `LIBS` to point to this library for linking.

### rndaddr program

If you will do `make all`, then you will also get a demo program named rndaddr. It statically links librandsaddr.a library,
and you can use it for random address generation the same way as `randsaddr.so` preloadable.

You do not need to set RANDSADDR environment variable with it. If specifying simple address prefix, you just call it like:

```
rndaddr 2000::/3
```

With complex configuration strings, you must specify the type of desired address with `-6` or `-4` command line switches:

```
rndaddr -4 '2000::/3,127.0.0.0/12'
```

In almost all cases, this program can be used as both as API reference, and as a drop-in replacement for my older rndaddr from lynxbase.

### Further notes

Some apps (like Google Chrome) may consider `LD_PRELOAD` dangerous, and they will unset it automatically, or exit prematurely.
There is little you can do about it other than getting Chromium source, rebuilding it with removal of these anti-feature.
You may install proxy (maybe transparent one) which tolerate `LD_PRELOAD` and forward Chrome traffic through it.
One that comes to mind is Tor, with which this hack works flawlessly (at least for me now).

Another way is building this feature into libc or even implementing it as a Linux kernel module. I didn't considered
these yet, provided I had very little timeframe to implement this hack, so I decided to proceed with `LD_PRELOAD`
approach. One such easy hack-able libc is musl libc, I think it will be trivial to insert this code there.
Although, I think your system runs on glibc, which is harder to deal with. And there is Android with bionic libc...

I guess most programs which do `connect(2)` won't poke at libc internals anyway. Portable apps shall not call
`syscall(2)` even.

### Copyright

This hack was written by Rys Andrey, May2022, maintained in 2022 - 2026. It is licensed under MIT license.
You don't need to pay royalties or other fees for using this software, just refer my name if you derive from it.
