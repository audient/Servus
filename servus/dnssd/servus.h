/* Copyright (c) 2014-2017, Stefan.Eilemann@epfl.ch
 *
 * This file is part of Servus <https://github.com/HBPVIS/Servus>
 *
 * This library is free software; you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License version 3.0 as published
 * by the Free Software Foundation.
 *
 * This library is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
 * FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
 * details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this library; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */

#ifndef _MSC_VER
#include <arpa/inet.h>
#include <sys/time.h>
#include <unistd.h>
#endif
#include <dns_sd.h>

#include "instanceInterfaces.h"

#include <algorithm>
#include <cassert>

#define WARN std::cerr << __FILE__ << ":" << __LINE__ << ": "

namespace servus
{
namespace dnssd
{
class Servus : public servus::Servus::Impl
{
public:
    explicit Servus(const std::string& name)
        : Servus::Impl(name)
        , _out(0)
        , _in(0)
        , _result(servus::Servus::Result::PENDING)
    {
    }

    virtual ~Servus()
    {
        withdraw();
        endBrowsing();
    }

    std::string getClassName() const { return "dnssd"; }
    servus::Servus::Result announce(const unsigned short port,
                                    const std::string& instance) final
    {
        if (_out)
            return servus::Servus::Result(servus::Servus::Result::PENDING);

        TXTRecordRef record;
        _createTXTRecord(record);

        const servus::Servus::Result result(DNSServiceRegister(
            &_out, 0 /* flags */, 0 /* all interfaces */,
            instance.empty() ? 0 : instance.c_str(), _name.c_str(),
            0 /* default domains */, 0 /* hostname */, htons(port),
            TXTRecordGetLength(&record), TXTRecordGetBytesPtr(&record),
            (DNSServiceRegisterReply)registerCBS_, this));
        TXTRecordDeallocate(&record);

        if (result)
            return _handleEvents(_out, ANNOUNCE_TIMEOUT);

        WARN << "DNSServiceRegister returned: " << result << std::endl;
        return result;
    }

    void withdraw() final
    {
        if (!_out)
            return;

        DNSServiceRefDeallocate(_out);
        _out = 0;
    }

    bool isAnnounced() const final { return _out != 0; }
    servus::Servus::Result beginBrowsing(
        const ::servus::Servus::Interface addr) final
    {
        if (_in)
            return servus::Servus::Result(servus::Servus::Result::PENDING);

        _instanceMap.clear();
        _browsedInterfaces.clear();
        return _browse(addr);
    }

    servus::Servus::Result browse(const int32_t timeout) final
    {
        return _handleEvents(_in, timeout);
    }

    void endBrowsing() final
    {
        if (!_in)
            return;

        DNSServiceRefDeallocate(_in);
        _in = 0;
    }

    bool isBrowsing() const final { return _in != 0; }
private:
    DNSServiceRef _out; //!< used for announce()
    DNSServiceRef _in;  //!< used to browse()
    int32_t _result;
    static constexpr int32_t RESOLVE_TIMEOUT = 500; //!< ms
    bool _resolved = false; //!< the resolve in progress was answered
    DNSServiceErrorType _resolveError = kDNSServiceErr_NoError; //!< ...or failed
    std::string _browsedName;
    InstanceInterfaces _browsedInterfaces; //!< where each instance is seen

    servus::Servus::Result _browse(const ::servus::Servus::Interface addr)
    {
        assert(!_in);
        const DNSServiceErrorType error =
            DNSServiceBrowse(&_in, 0, addr, _name.c_str(), "",
                             (DNSServiceBrowseReply)_browseCBS, this);

        if (error != kDNSServiceErr_NoError)
        {
            WARN << "DNSServiceDiscovery error: " << error << " for " << _name
                 << " on " << addr << std::endl;
            endBrowsing();
        }
        return servus::Servus::Result(error);
    }

    void _updateRecord() final
    {
        if (!_out)
            return;

        TXTRecordRef record;
        _createTXTRecord(record);

        const DNSServiceErrorType error =
            DNSServiceUpdateRecord(_out, 0, 0, TXTRecordGetLength(&record),
                                   TXTRecordGetBytesPtr(&record), 0);
        TXTRecordDeallocate(&record);
        if (error != kDNSServiceErr_NoError)
            WARN << "DNSServiceUpdateRecord error: " << error << std::endl;
    }

    void _createTXTRecord(TXTRecordRef& record)
    {
        TXTRecordCreate(&record, 0, 0);
        for (const auto& i : _data)
        {
            const std::string& key = i.first;
            const std::string& value = i.second;
            const uint8_t valueSize =
                value.length() > 255 ? 255 : uint8_t(value.length());
            TXTRecordSetValue(&record, key.c_str(), valueSize, value.c_str());
        }
    }

    servus::Servus::Result _handleEvents(DNSServiceRef service,
                                         const int32_t timeout = -1)
    {
        assert(service);
        if (!service)
            return servus::Servus::Result(kDNSServiceErr_Unknown);

        const int fd = DNSServiceRefSockFD(service);
        const int nfds = fd + 1;

        assert(fd >= 0);
        if (fd < 0)
            return servus::Servus::Result(kDNSServiceErr_BadParam);

        while (_result == servus::Servus::Result::PENDING)
        {
            fd_set fdSet;
            FD_ZERO(&fdSet);
            FD_SET(fd, &fdSet);

            struct timeval tv;
            tv.tv_sec = timeout / 1000;
            tv.tv_usec = (timeout % 1000) * 1000;

            const int result =
                ::select(nfds, &fdSet, 0, 0, timeout < 0 ? 0 : &tv);
            switch (result)
            {
            case 0: // timeout
                _result = kDNSServiceErr_NoError;
                break;

            case -1: // error
                WARN << "Select error: " << strerror(errno) << " (" << errno
                     << ")" << std::endl;
                if (errno != EINTR)
                {
                    withdraw();
                    _result = errno;
                }
                break;

            default:
                if (FD_ISSET(fd, &fdSet))
                {
                    const DNSServiceErrorType error =
                        DNSServiceProcessResult(service);

                    if (error != kDNSServiceErr_NoError)
                    {
                        WARN << "DNSServiceProcessResult error: " << error
                             << std::endl;
                        withdraw();
                        _result = error;
                    }
                }
                break;
            }
        }

        const servus::Servus::Result result(_result);
        _result = servus::Servus::Result::PENDING; // reset for next operation
        return result;
    }

    static void DNSSD_API registerCBS_(DNSServiceRef, DNSServiceFlags,
                             DNSServiceErrorType error, const char* name,
                             const char* type, const char* domain,
                             Servus* servus)
    {
        servus->registerCB_(name, type, domain, error);
    }

    void registerCB_(const char* /*name*/, const char* /*type*/,
                     const char* /*domain*/, DNSServiceErrorType error)
    {
        // if( error == kDNSServiceErr_NoError)
        //    LBINFO << "Registered " << name << "." << type << "." << domain
        //              << std::endl;

        if (error != kDNSServiceErr_NoError)
        {
            WARN << "Register callback error: " << error << std::endl;
            withdraw();
        }
        _result = error;
    }

    static void DNSSD_API _browseCBS(DNSServiceRef, DNSServiceFlags flags,
                           uint32_t interfaceIdx, DNSServiceErrorType error,
                           const char* name, const char* type,
                           const char* domain, Servus* servus)
    {
        servus->browseCB_(flags, interfaceIdx, error, name, type, domain);
    }

    void browseCB_(DNSServiceFlags flags, uint32_t interfaceIdx,
                   DNSServiceErrorType error, const char* name,
                   const char* type, const char* domain)
    {
        if (error != kDNSServiceErr_NoError)
        {
            WARN << "Browse callback error: " << error << std::endl;
            return;
        }

        if (flags & kDNSServiceFlagsAdd)
        {
            // Resolved on every interface's add, not only the first: a
            // service restarted under the same name is seen as an add on an
            // interface where the old one hasn't been removed yet, and its
            // port and TXT record are the new ones. Listeners hear of it only
            // when it's new or its values changed.
            _browsedInterfaces.add(name, interfaceIdx);

            // No answer on this interface: ask on any before leaving the
            // instance unreported. One already resolved elsewhere doesn't
            // need it, and each unanswered resolve blocks the browse.
            if (_resolve(name, type, domain, interfaceIdx) !=
                    ResolveOutcome::answered &&
                interfaceIdx != kDNSServiceInterfaceIndexAny &&
                !_isReported(name))
            {
                _resolve(name, type, domain, kDNSServiceInterfaceIndexAny);
            }
        }
        else // dns_sd.h: callback with the Add flag NOT set indicates a Remove
        {
            if (!_browsedInterfaces.contains(name))
                return; // already gone

            // Gone from this interface; only gone once it's gone from all.
            if (!_browsedInterfaces.remove(name, interfaceIdx))
            {
                if (!_isReported(name))
                    return; // never resolved, so nothing to check or report

                // Still seen on another interface, so check it still answers:
                // an interface whose remove never comes (an adapter back with
                // a new index) would otherwise keep a server that has gone
                // listed for good. Only an explicit failure counts as gone:
                // no answer in time is no proof, and dropping an instance
                // that's still there loses it, as no further add comes for
                // it. An answer refreshes its values, which may be a
                // restarted service's.
                if (_resolve(name, type, domain,
                             kDNSServiceInterfaceIndexAny) !=
                    ResolveOutcome::failed)
                {
                    return;
                }

                _browsedInterfaces.forget(name);
            }

            // Listeners only hear an instance removed that they heard added.
            if (_instanceMap.erase(name) == 0)
                return;

            for (Listener* listener : _listeners)
                listener->instanceRemoved(name);
        }
    }

    /** Whether listeners have been told the instance was added. */
    bool _isReported(const std::string& name) const
    {
        return _instanceMap.count(name) != 0;
    }

    enum class ResolveOutcome
    {
        answered,
        failed,   //!< mDNS answered with an error: the instance isn't there
        noAnswer  //!< no answer in time, or couldn't ask: unknown
    };

    /**
     * Resolves an instance on an interface (kDNSServiceInterfaceIndexAny for
     * any). An answer stores its values, and tells the listeners if the
     * instance is new or they changed.
     */
    ResolveOutcome _resolve(const char* name, const char* type,
                            const char* domain, const uint32_t interfaceIdx)
    {
        _browsedName = name;
        _resolved = false;
        _resolveError = kDNSServiceErr_NoError;

        DNSServiceRef service = 0;
        const DNSServiceErrorType error =
            DNSServiceResolve(&service, 0, interfaceIdx, name, type, domain,
                              (DNSServiceResolveReply)resolveCBS_, this);

        if (error != kDNSServiceErr_NoError || !service)
        {
            WARN << "DNSServiceResolve error " << error << " for " << name
                 << " on interface " << interfaceIdx << std::endl;
            if (service)
                DNSServiceRefDeallocate(service);
            return ResolveOutcome::noAnswer;
        }

        _handleEvents(service, RESOLVE_TIMEOUT);
        DNSServiceRefDeallocate(service);

        if (_resolved)
            return ResolveOutcome::answered;

        if (_resolveError != kDNSServiceErr_NoError)
        {
            WARN << "Resolving " << name << " on interface " << interfaceIdx
                 << " failed with error " << _resolveError << std::endl;
            return ResolveOutcome::failed;
        }

        WARN << "Resolving " << name << " on interface " << interfaceIdx
             << " got no answer within " << RESOLVE_TIMEOUT << " ms"
             << std::endl;
        return ResolveOutcome::noAnswer;
    }

    static void DNSSD_API resolveCBS_(DNSServiceRef, DNSServiceFlags,
                            uint32_t /*interfaceIdx*/,
                            DNSServiceErrorType error, const char* /*name*/,
                            const char* host, uint16_t port,
                            uint16_t txtLen, const unsigned char* txt,
                            Servus* servus)
    {
        if (error == kDNSServiceErr_NoError)
            servus->resolveCB_(host, txtLen, txt, port);
        else
            servus->_resolveError = error;
        servus->_result = error;
    }

    void resolveCB_(const char* host, uint16_t txtLen, const unsigned char* txt, uint16_t port)
    {
        _resolved = true;

        // Replaced, not merged: the instance may now be a restarted service
        // whose record no longer has keys the old one had.
        ValueMap values;
        values["servus_host"] = host;
        values["servus_port"] =  std::to_string(static_cast<int>(ntohs(port)));

        char key[256] = {0};
        const char* value = 0;
        uint8_t valueLen = 0;

        uint16_t i = 0;
        while (TXTRecordGetItemAtIndex(txtLen, txt, i, sizeof(key), key,
                                       &valueLen, (const void**)(&value)) ==
               kDNSServiceErr_NoError)
        {
            values[key] = std::string(value, valueLen);
            ++i;
        }

        // Seen again (another interface, or checked on a remove) as it was:
        // listeners already know it.
        const auto known = _instanceMap.find(_browsedName);
        if (known != _instanceMap.end() && known->second == values)
            return;

        _instanceMap[_browsedName] = std::move(values);
        for (Listener* listener : _listeners)
            listener->instanceAdded(_browsedName);
    }
};
}
}
