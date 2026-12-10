/* Copyright (c) 2026, Audient Ltd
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

/*
 * Servus on Windows' own DNS-SD API (windns.h, dnsapi.dll; Windows 10 and
 * later), so Bonjour needn't be installed.
 *
 * Windows calls back on threads of its own. Every request keeps its state in
 * an object the callback alone touches, and listeners are still only called
 * from browse(), on the caller's thread. A request whose last callback doesn't
 * come in time is left allocated rather than freed under a callback that may
 * still arrive.
 *
 * It can't work beside another mDNS responder. Windows asks for unicast
 * replies (the QU bit), and a reply sent to <this host>:5353 goes to the one
 * socket bound to that address most specifically: Bonjour's, Dante
 * Discovery's or NI's, never Windows' own on 0.0.0.0. Remote instances are
 * then never seen, though this host's are. servus.cpp uses the dnssd backend
 * instead where Bonjour is running; Dante's and NI's responders can't be
 * used that way, so a host with only those can't browse remote instances.
 *
 * How it differs from the dnssd backend:
 * - Windows reports a browsed instance as a PTR record with a TTL, not as an
 *   add or remove per interface. Its values come from the SRV and TXT records
 *   sent with it; it's resolved only when they're missing. A TTL of 0 (a
 *   goodbye) removes the instance, unless a resolve finds it restarted. An
 *   instance that isn't seen again within its TTL is resolved, and removed if
 *   it no longer answers.
 * - A browse that Windows ends, or one that couldn't start (no network), is
 *   restarted from browse(), so isBrowsing() stays true until endBrowsing().
 * - Only Servus::IF_ALL is supported.
 * - Windows (seen on 11, build 26300) sends no goodbye when it deregisters an
 *   instance whose name has a dot in it, so browsers see such an instance
 *   go only once it stops answering at the end of its TTL (75 minutes).
 * - Result codes are Win32 error codes.
 */

#ifndef SERVUS_WINDNS_SERVUS_H
#define SERVUS_WINDNS_SERVUS_H

#include <winsock2.h>
#include <windows.h>
#include <windns.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cwctype>
#include <deque>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#define SERVUS_WINDNS_WARN std::cerr << __FILE__ << ":" << __LINE__ << ": "

namespace servus
{
namespace windns
{
namespace detail
{
inline std::wstring toWide(const std::string& utf8)
{
    if (utf8.empty())
        return {};

    const int size = MultiByteToWideChar(CP_UTF8, 0, utf8.data(),
                                         int(utf8.size()), nullptr, 0);
    if (size <= 0)
        return {};

    std::wstring wide(size_t(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), int(utf8.size()), &wide[0],
                        size);
    return wide;
}

inline std::string toUtf8(const wchar_t* wide)
{
    if (!wide || !*wide)
        return {};

    const int size = WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0,
                                         nullptr, nullptr);
    if (size <= 1)
        return {};

    std::string utf8(size_t(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, &utf8[0], size, nullptr,
                        nullptr);
    utf8.resize(size_t(size - 1)); // without the terminator
    return utf8;
}

/** The system's message for a Win32 error code. */
inline std::string errorString(const DWORD code)
{
    char* buffer = nullptr;
    const DWORD size =
        FormatMessageA(FORMAT_MESSAGE_ALLOCATE_BUFFER |
                           FORMAT_MESSAGE_FROM_SYSTEM |
                           FORMAT_MESSAGE_IGNORE_INSERTS,
                       nullptr, code, 0, reinterpret_cast<LPSTR>(&buffer), 0,
                       nullptr);

    std::string message = size && buffer ? std::string(buffer, size)
                                         : "error " + std::to_string(code);
    if (buffer)
        LocalFree(buffer);

    while (!message.empty() &&
           (message.back() == '\n' || message.back() == '\r' ||
            message.back() == ' '))
    {
        message.pop_back();
    }
    return message;
}

/** An instance name as one DNS label: its dots and backslashes escaped. */
inline std::string escapeLabel(const std::string& label)
{
    std::string escaped;
    for (const char c : label)
    {
        if (c == '.' || c == '\\')
            escaped += '\\';
        escaped += c;
    }
    return escaped;
}

/** The inverse of escapeLabel(), which also decodes \DDD (RFC 1035). */
inline std::string unescapeLabel(const std::string& label)
{
    const auto isDigit = [&label](const size_t i) {
        return i < label.size() && label[i] >= '0' && label[i] <= '9';
    };

    std::string unescaped;
    for (size_t i = 0; i < label.size(); ++i)
    {
        if (label[i] != '\\' || i + 1 == label.size())
        {
            unescaped += label[i];
            continue;
        }

        if (isDigit(i + 1) && isDigit(i + 2) && isDigit(i + 3))
        {
            const int value = (label[i + 1] - '0') * 100 +
                              (label[i + 2] - '0') * 10 + (label[i + 3] - '0');
            if (value < 256)
            {
                unescaped += char(value);
                i += 3;
                continue;
            }
        }
        unescaped += label[++i];
    }
    return unescaped;
}

inline std::wstring withoutTrailingDot(std::wstring name)
{
    if (!name.empty() && name.back() == L'.')
        name.pop_back();
    return name;
}

/** Whether two DNS names are the same, ignoring case and a trailing dot. */
inline bool sameName(const wchar_t* name, const std::wstring& other)
{
    return name && _wcsicmp(withoutTrailingDot(name).c_str(),
                            withoutTrailingDot(other).c_str()) == 0;
}

/** This machine's host name, which Windows answers for as <name>.local. */
inline std::wstring computerName()
{
    wchar_t name[MAX_COMPUTERNAME_LENGTH + 64] = {};
    DWORD size = DWORD(sizeof(name) / sizeof(name[0]));
    if (GetComputerNameExW(ComputerNameDnsHostname, name, &size) && size > 0)
        return std::wstring(name, size);

    size = DWORD(sizeof(name) / sizeof(name[0]));
    if (GetComputerNameW(name, &size) && size > 0)
        return std::wstring(name, size);

    return L"localhost";
}

/** A host name as stored: without a trailing dot, whichever source. */
inline std::string hostValue(const wchar_t* host)
{
    return host ? toUtf8(withoutTrailingDot(host).c_str()) : std::string();
}

/** A DNS name as a key that ignores case and a trailing dot. */
inline std::wstring nameKey(const wchar_t* name)
{
    std::wstring key = withoutTrailingDot(name ? name : L"");
    for (auto& c : key)
        c = static_cast<wchar_t>(towlower(c));
    return key;
}

/** The values a resolve answers with, as the dnssd backend stores them. */
inline ValueMap toValues(const DNS_SERVICE_INSTANCE& instance)
{
    ValueMap values;
    values["servus_host"] = hostValue(instance.pszHostName);
    values["servus_port"] = std::to_string(static_cast<int>(instance.wPort));

    for (DWORD i = 0; i < instance.dwPropertyCount; ++i)
    {
        if (!instance.keys || !instance.keys[i])
            continue;
        values[toUtf8(instance.keys[i])] =
            instance.values ? toUtf8(instance.values[i]) : std::string();
    }
    return values;
}

/**
 * The same values from a browse's SRV and TXT records. Windows sends them
 * with the PTR record that reports an instance, so a remote instance needn't
 * be resolved: DnsServiceResolve has been seen not to answer for one.
 */
inline ValueMap toValues(const DNS_SRV_DATAW& srv, const DNS_TXT_DATAW* txt)
{
    ValueMap values;
    values["servus_host"] = hostValue(srv.pNameTarget);
    values["servus_port"] = std::to_string(static_cast<int>(srv.wPort));

    for (DWORD i = 0; txt && i < txt->dwStringCount; ++i)
    {
        const std::string item = toUtf8(txt->pStringArray[i]);
        const size_t equals = item.find('=');
        const std::string key = item.substr(0, equals);
        if (key.empty())
            continue; // an empty TXT record is one empty string
        values[key] =
            equals == std::string::npos ? std::string() : item.substr(equals + 1);
    }
    return values;
}

/**
 * The completion of one asynchronous request: Windows completes it on a
 * thread of its own while the requesting thread waits.
 */
class Completion
{
public:
    void complete(const DWORD status)
    {
        {
            std::lock_guard<std::mutex> lock(_mutex);
            _done = true;
            _status = status;
        }
        _condition.notify_all();
    }

    /** @return true if complete within timeout ms; < 0 waits for good. */
    bool wait(const int32_t timeout)
    {
        std::unique_lock<std::mutex> lock(_mutex);
        const auto done = [this] { return _done; };
        if (timeout < 0)
        {
            _condition.wait(lock, done);
            return true;
        }
        return _condition.wait_for(lock, std::chrono::milliseconds(timeout),
                                   done);
    }

    bool isDone()
    {
        std::lock_guard<std::mutex> lock(_mutex);
        return _done;
    }

    DWORD getStatus()
    {
        std::lock_guard<std::mutex> lock(_mutex);
        return _status;
    }

private:
    std::mutex _mutex;
    std::condition_variable _condition;
    bool _done = false;
    DWORD _status = ERROR_SUCCESS;
};

/** An announced service; registered, then deregistered, by one request. */
struct Registration
{
    std::wstring instanceName;
    std::wstring hostName;
    PDNS_SERVICE_INSTANCE service = nullptr;
    DNS_SERVICE_REGISTER_REQUEST request{};
    DNS_SERVICE_CANCEL cancel{};
    Completion registered;
    Completion deregistered;
    std::atomic<bool> deregistering{false};

    ~Registration()
    {
        if (service)
            DnsServiceFreeInstance(service);
    }

    static VOID WINAPI onComplete(const DWORD status, PVOID context,
                                  PDNS_SERVICE_INSTANCE instance)
    {
        auto* self = static_cast<Registration*>(context);

        // An instance handed back is ours to free, as a resolve's is, unless
        // it's the one we registered, which the destructor frees.
        if (instance && instance != self->service)
            DnsServiceFreeInstance(instance);

        if (self->deregistering)
            self->deregistered.complete(status);
        else
            self->registered.complete(status);
    }
};

/** One resolve of an instance to its host, port and TXT values. */
struct Resolution
{
    std::wstring queryName;
    DNS_SERVICE_RESOLVE_REQUEST request{};
    DNS_SERVICE_CANCEL cancel{};
    Completion completion;
    // Written before completion.complete(), read only after it's done.
    ValueMap values;
    bool found = false;

    static VOID WINAPI onComplete(const DWORD status, PVOID context,
                                  PDNS_SERVICE_INSTANCE instance)
    {
        auto* self = static_cast<Resolution*>(context);
        if (status == ERROR_SUCCESS && instance)
        {
            self->values = toValues(*instance);
            self->found = true;
        }
        if (instance)
            DnsServiceFreeInstance(instance);
        self->completion.complete(status);
    }
};

/** A running browse, and the instances it has reported not yet handled. */
struct Browse
{
    struct Found
    {
        std::wstring name; //!< <instance>.<type>.local
        DWORD ttl;         //!< s; 0 is a goodbye
        bool hasValues;    //!< the report carried its SRV record
        ValueMap values;   //!< from its SRV and TXT records, if it did
    };

    std::wstring queryName;
    DNS_SERVICE_BROWSE_REQUEST request{};
    DNS_SERVICE_CANCEL cancel{};

    static VOID WINAPI onResult(const DWORD status, PVOID context,
                                PDNS_RECORD records)
    {
        auto* self = static_cast<Browse*>(context);

        // The DNS-SD functions are Unicode only, whatever the build's
        // character set, so the records are DNS_RECORDW.
        const auto first = reinterpret_cast<PDNS_RECORDW>(records);

        // Each instance's SRV and TXT records, sent along with its PTR
        std::map<std::wstring, const DNS_SRV_DATAW*> srvs;
        std::map<std::wstring, const DNS_TXT_DATAW*> txts;
        for (auto* record = first; record; record = record->pNext)
        {
            if (record->wType == DNS_TYPE_SRV && record->Data.SRV.pNameTarget)
                srvs[nameKey(record->pName)] = &record->Data.SRV;
            else if (record->wType == DNS_TYPE_TEXT)
                txts[nameKey(record->pName)] = &record->Data.TXT;
        }

        std::vector<Found> results;
        for (auto* record = first; record; record = record->pNext)
        {
            if (record->wType != DNS_TYPE_PTR || !record->Data.PTR.pNameHost ||
                !sameName(record->pName, self->queryName))
            {
                continue;
            }

            Found found{record->Data.PTR.pNameHost, record->dwTtl, false, {}};
            const std::wstring key = nameKey(record->Data.PTR.pNameHost);
            const auto srv = srvs.find(key);
            if (found.ttl != 0 && srv != srvs.end())
            {
                const auto txt = txts.find(key);
                found.values = toValues(*srv->second,
                                        txt == txts.end() ? nullptr : txt->second);
                found.hasValues = true;
            }
            results.push_back(std::move(found));
        }
        if (records)
            DnsRecordListFree(records, DnsFreeRecordList);

        {
            std::lock_guard<std::mutex> lock(self->_mutex);
            self->_found.insert(self->_found.end(), results.begin(),
                                results.end());

            if (status == ERROR_CANCELLED)
                self->_ended = true;
            else if (status != ERROR_SUCCESS && status != DNS_INFO_NO_RECORDS)
            {
                self->_error = status;
                self->_ended = true;
            }
        }
        self->_condition.notify_all();
    }

    /**
     * Waits up to timeout ms (< 0 for good) for instances, or for the browse
     * to end. @return the instances reported since the last call.
     */
    std::deque<Found> take(const int32_t timeout)
    {
        std::unique_lock<std::mutex> lock(_mutex);
        const auto ready = [this] { return !_found.empty() || _ended; };
        if (timeout < 0)
            _condition.wait(lock, ready);
        else
            _condition.wait_for(lock, std::chrono::milliseconds(timeout),
                                ready);

        std::deque<Found> found;
        found.swap(_found);
        return found;
    }

    /** Whether Windows won't call back again: cancelled or failed. */
    bool hasEnded(DWORD* error = nullptr)
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (error)
            *error = _error;
        return _ended;
    }

    /** @return true if the browse ended within timeout ms. */
    bool waitEnded(const int32_t timeout)
    {
        std::unique_lock<std::mutex> lock(_mutex);
        return _condition.wait_for(lock, std::chrono::milliseconds(timeout),
                                   [this] { return _ended; });
    }

private:
    std::mutex _mutex;
    std::condition_variable _condition;
    std::deque<Found> _found;
    DWORD _error = ERROR_SUCCESS;
    bool _ended = false;
};
} // namespace detail

class Servus : public servus::Servus::Impl
{
    using Result = servus::Servus::Result;
    using Clock = std::chrono::steady_clock;

public:
    explicit Servus(const std::string& name)
        : servus::Servus::Impl(name)
    {
    }

    ~Servus() override
    {
        withdraw();
        endBrowsing();
    }

    std::string getClassName() const final { return "windns"; }

    Result announce(const unsigned short port,
                    const std::string& instance) final
    {
        if (_registration)
            return Result(Result::PENDING);

        _port = port;
        _instance = instance;
        return _register();
    }

    void withdraw() final { _deregister(); }

    bool isAnnounced() const final { return bool(_registration); }

    Result beginBrowsing(const ::servus::Servus::Interface addr) final
    {
        if (_browsing)
            return Result(Result::PENDING);

        if (addr != ::servus::Servus::IF_ALL)
        {
            SERVUS_WINDNS_WARN << "Only browsing on all interfaces is supported"
                               << std::endl;
            return Result(ERROR_NOT_SUPPORTED);
        }

        _instanceMap.clear();
        _seen.clear();
        _browsing = true;

        // A browse that can't start now (no network yet) is retried from
        // browse(), so browsing goes on either way.
        return _startBrowse();
    }

    Result browse(const int32_t timeout) final
    {
        if (!_browsing)
            return Result(ERROR_INVALID_HANDLE);

        for (;;)
        {
            if ((!_browse || _browse->hasEnded()) && Clock::now() >= _nextStart)
            {
                _stopBrowse();
                _startBrowse();
            }

            std::deque<detail::Browse::Found> found;
            if (_browse)
                found = _browse->take(timeout);
            else
                std::this_thread::sleep_for(std::chrono::milliseconds(
                    timeout < 0 ? RESTART_INTERVAL_MS : timeout));

            if (found.empty())
            {
                _checkExpired();
                return Result(Result::SUCCESS);
            }

            _handle(found);
            _checkExpired();
        }
    }

    void endBrowsing() final
    {
        if (!_browsing)
            return;

        _browsing = false;
        _stopBrowse();
    }

    bool isBrowsing() const final { return _browsing; }

private:
    static constexpr int32_t RESOLVE_TIMEOUT_MS = 500;
    //! How long a cancel or deregister may take to be confirmed.
    static constexpr int32_t CANCEL_TIMEOUT_MS = 1000;
    //! The least time between restarts of a browse that ended.
    static constexpr int32_t RESTART_INTERVAL_MS = 5000;
    //! How soon an instance that didn't answer a resolve is asked again,
    //! doubling with each further failure up to MAX_RETRY_INTERVAL_MS: a
    //! stale cached PTR record is reported for its whole TTL (75 minutes).
    static constexpr int32_t RETRY_INTERVAL_MS = 5000;
    static constexpr int32_t MAX_RETRY_INTERVAL_MS = 60000;
    //! The least time before a reported instance is checked again.
    static constexpr DWORD MIN_TTL_S = 10;

    enum class ResolveOutcome
    {
        answered,
        failed,  //!< answered with an error: the instance isn't there
        noAnswer //!< no answer in time, or couldn't ask: unknown
    };

    /** A browsed instance: where to resolve it, and when to check it. */
    struct Seen
    {
        std::wstring fullName;
        DWORD ttl = 0;
        Clock::time_point lastSeen;
        Clock::time_point nextCheck;
        unsigned failures = 0; //!< resolves unanswered since the last answer
    };

    unsigned short _port = 0;
    std::string _instance;
    std::unique_ptr<detail::Registration> _registration;

    bool _browsing = false;
    std::unique_ptr<detail::Browse> _browse;
    Clock::time_point _nextStart;
    std::map<std::string, Seen> _seen;

    /** <type>.local, the name browsed and every instance's suffix. */
    std::wstring _typeName() const
    {
        return detail::withoutTrailingDot(detail::toWide(_name)) + L".local";
    }

    // Announce

    Result _register()
    {
        auto registration = std::make_unique<detail::Registration>();

        const std::wstring label = _instance.empty()
                                       ? detail::computerName()
                                       : detail::toWide(_instance);
        registration->instanceName =
            detail::toWide(detail::escapeLabel(detail::toUtf8(label.c_str()))) +
            L"." + _typeName();
        registration->hostName = detail::computerName() + L".local";

        std::vector<std::wstring> keys;
        std::vector<std::wstring> values;
        for (const auto& i : _data)
        {
            keys.push_back(detail::toWide(i.first));
            values.push_back(detail::toWide(
                i.second.size() > 255 ? i.second.substr(0, 255) : i.second));
        }

        std::vector<PCWSTR> keyPointers;
        std::vector<PCWSTR> valuePointers;
        for (size_t i = 0; i < keys.size(); ++i)
        {
            keyPointers.push_back(keys[i].c_str());
            valuePointers.push_back(values[i].c_str());
        }

        registration->service = DnsServiceConstructInstance(
            registration->instanceName.c_str(), registration->hostName.c_str(),
            nullptr, nullptr, _port, 0, 0, DWORD(keyPointers.size()),
            keyPointers.empty() ? nullptr : keyPointers.data(),
            valuePointers.empty() ? nullptr : valuePointers.data());

        if (!registration->service)
        {
            const DWORD error = GetLastError();
            SERVUS_WINDNS_WARN << "DnsServiceConstructInstance error: " << error
                               << std::endl;
            return Result(int32_t(error ? error : ERROR_OUTOFMEMORY));
        }

        auto& request = registration->request;
        request.Version = DNS_QUERY_REQUEST_VERSION1;
        request.InterfaceIndex = 0; // all
        request.pServiceInstance = registration->service;
        request.pRegisterCompletionCallback = &detail::Registration::onComplete;
        request.pQueryContext = registration.get();
        request.hCredentials = nullptr;
        request.unicastEnabled = FALSE;

        const DWORD status =
            DnsServiceRegister(&request, &registration->cancel);
        if (status != DNS_REQUEST_PENDING)
        {
            SERVUS_WINDNS_WARN << "DnsServiceRegister error: " << status << " "
                               << detail::errorString(status) << std::endl;
            return Result(int32_t(status));
        }

        if (registration->registered.wait(ANNOUNCE_TIMEOUT))
        {
            const DWORD result = registration->registered.getStatus();
            if (result != ERROR_SUCCESS)
            {
                SERVUS_WINDNS_WARN << "Register callback error: " << result
                                   << " " << detail::errorString(result)
                                   << std::endl;
                return Result(int32_t(result));
            }
        }
        // Not confirmed in time: it stays registered, and counts as announced,
        // as the dnssd backend's does.

        _registration = std::move(registration);
        return Result(Result::SUCCESS);
    }

    void _deregister()
    {
        if (!_registration)
            return;

        auto registration = std::move(_registration);

        if (!registration->registered.isDone())
        {
            DnsServiceRegisterCancel(&registration->cancel);
            if (!registration->registered.wait(CANCEL_TIMEOUT_MS))
            {
                SERVUS_WINDNS_WARN << "Registration cancel not confirmed; its "
                                      "request is left allocated"
                                   << std::endl;
                registration.release();
                return;
            }
        }

        if (registration->registered.getStatus() != ERROR_SUCCESS)
            return; // never registered, or cancelled: nothing to deregister

        registration->deregistering = true;
        const DWORD status =
            DnsServiceDeRegister(&registration->request, nullptr);
        if (status != DNS_REQUEST_PENDING)
        {
            SERVUS_WINDNS_WARN << "DnsServiceDeRegister error: " << status
                               << " " << detail::errorString(status)
                               << std::endl;
            return;
        }

        if (!registration->deregistered.wait(CANCEL_TIMEOUT_MS))
        {
            SERVUS_WINDNS_WARN << "Deregistration not confirmed; its request "
                                  "is left allocated"
                               << std::endl;
            registration.release();
            return;
        }

        const DWORD result = registration->deregistered.getStatus();
        if (result != ERROR_SUCCESS)
            SERVUS_WINDNS_WARN << "Deregister callback error: " << result << " "
                               << detail::errorString(result) << std::endl;
    }

    /** Windows can't update a registration's TXT record: register anew. */
    void _updateRecord() final
    {
        if (!_registration)
            return;

        _deregister();
        const Result result = _register();
        if (!result)
            SERVUS_WINDNS_WARN << "Re-announcing with new values failed: "
                               << result.getCode() << std::endl;
    }

    // Browse

    Result _startBrowse()
    {
        _nextStart = Clock::now() +
                     std::chrono::milliseconds(RESTART_INTERVAL_MS);

        auto browse = std::make_unique<detail::Browse>();
        browse->queryName = _typeName();

        auto& request = browse->request;
        request.Version = DNS_QUERY_REQUEST_VERSION1;
        request.InterfaceIndex = 0; // all
        request.QueryName = browse->queryName.c_str();
        request.pBrowseCallback = &detail::Browse::onResult;
        request.pQueryContext = browse.get();

        const DNS_STATUS status = DnsServiceBrowse(&request, &browse->cancel);
        if (status != DNS_REQUEST_PENDING)
        {
            SERVUS_WINDNS_WARN << "DnsServiceBrowse error for " << _name << ": "
                               << status << " " << detail::errorString(status)
                               << "; retried while browsing" << std::endl;
            return Result(int32_t(status));
        }

        _browse = std::move(browse);
        return Result(Result::SUCCESS);
    }

    void _stopBrowse()
    {
        if (!_browse)
            return;

        auto browse = std::move(_browse);

        DWORD error = ERROR_SUCCESS;
        if (browse->hasEnded(&error))
        {
            if (error != ERROR_SUCCESS)
                SERVUS_WINDNS_WARN << "Browse for " << _name
                                   << " ended with error " << error << " "
                                   << detail::errorString(error) << std::endl;
            return; // Windows won't call back again
        }

        DnsServiceBrowseCancel(&browse->cancel);
        if (!browse->waitEnded(CANCEL_TIMEOUT_MS))
        {
            SERVUS_WINDNS_WARN << "Browse cancel not confirmed; its request is "
                                  "left allocated"
                               << std::endl;
            browse.release();
        }
    }

    void _handle(const std::deque<detail::Browse::Found>& found)
    {
        // Windows reports an instance several times at once (once per
        // interface): handling it once is enough, and each unanswered resolve
        // blocks the browse. Announcements and goodbyes are handled apart, as
        // a restarted service's can come together.
        std::set<std::string> resolved;
        std::set<std::string> goodbyes;
        const auto now = Clock::now();

        for (const auto& instance : found)
        {
            std::string name;
            if (!_instanceLabel(instance.name, name))
                continue;

            if (instance.ttl == 0)
            {
                if (goodbyes.insert(name).second)
                    _goodbye(name, instance.name);
                continue;
            }

            Seen& seen = _seen[name];
            seen.fullName = instance.name;
            seen.ttl = instance.ttl;
            seen.lastSeen = now;

            // Every report's values are taken, not only the first's: a
            // service restarted under the same name is reported again, with
            // the new port and TXT record. Listeners hear of it only when it's
            // new or its values changed.
            if (instance.hasValues)
            {
                _store(name, instance.values);
                _scheduleCheck(name, true);
                continue;
            }

            // Without its SRV record it's resolved instead, once per batch
            if (!resolved.insert(name).second)
                continue;

            const bool answered =
                _resolve(name, instance.name, seen.failures == 0) ==
                ResolveOutcome::answered;
            _scheduleCheck(name, answered);
        }
    }

    /**
     * An instance said goodbye. It may be a restarted service's old one, or
     * a re-announce with new values, whose goodbye came with or after the new
     * announcement: one that still answers a resolve is kept, with its new
     * values. Windows drops its cached records on a goodbye, so an answer
     * comes from the instance itself.
     */
    void _goodbye(const std::string& name, const std::wstring& fullName)
    {
        if (!_isReported(name))
        {
            _seen.erase(name);
            return;
        }

        if (_resolve(name, fullName, false) == ResolveOutcome::answered)
        {
            _scheduleCheck(name, true);
            return;
        }

        _seen.erase(name);
        _remove(name);
    }

    /**
     * Checks the instances not reported again within their TTL, and resolves
     * again those that haven't answered yet. Windows may not report every
     * goodbye, so an instance that has stopped answering is removed.
     */
    void _checkExpired()
    {
        const auto now = Clock::now();
        for (auto i = _seen.begin(); i != _seen.end();)
        {
            Seen& seen = i->second;
            if (seen.nextCheck > now)
            {
                ++i;
                continue;
            }

            const std::string name = i->first;
            const bool reported = _isReported(name);

            // Never answered, and not reported again within its TTL: gone.
            if (!reported &&
                now >= seen.lastSeen + std::chrono::seconds(seen.ttl))
            {
                i = _seen.erase(i);
                continue;
            }

            if (_resolve(name, seen.fullName, seen.failures == 0) ==
                ResolveOutcome::answered)
            {
                _scheduleCheck(name, true);
                ++i;
                continue;
            }

            if (!reported)
            {
                _scheduleCheck(name, false);
                ++i;
                continue;
            }

            i = _seen.erase(i);
            _remove(name);
        }
    }

    /**
     * When to check an instance next: its TTL from now if it answered, or
     * after a retry interval that grows with each unanswered resolve.
     */
    void _scheduleCheck(const std::string& name, const bool answered)
    {
        const auto i = _seen.find(name);
        if (i == _seen.end())
            return;

        Seen& seen = i->second;
        const auto now = Clock::now();
        if (answered)
        {
            seen.failures = 0;
            seen.nextCheck = now + std::chrono::seconds(
                                       seen.ttl > MIN_TTL_S ? seen.ttl
                                                            : MIN_TTL_S);
            return;
        }

        const int32_t retry =
            RETRY_INTERVAL_MS << (seen.failures < 4 ? seen.failures : 4);
        seen.nextCheck = now + std::chrono::milliseconds(
                                   retry < MAX_RETRY_INTERVAL_MS
                                       ? retry
                                       : MAX_RETRY_INTERVAL_MS);
        ++seen.failures;
    }

    /** The instance name in <instance>.<type>.local, unescaped. */
    bool _instanceLabel(const std::wstring& fullName, std::string& name) const
    {
        const std::wstring full = detail::withoutTrailingDot(fullName);
        const std::wstring suffix = L"." + _typeName();
        if (full.size() <= suffix.size() ||
            _wcsicmp(full.c_str() + full.size() - suffix.size(),
                     suffix.c_str()) != 0)
        {
            return false;
        }

        name = detail::unescapeLabel(
            detail::toUtf8(full.substr(0, full.size() - suffix.size()).c_str()));
        return !name.empty();
    }

    /** Whether listeners have been told the instance was added. */
    bool _isReported(const std::string& name) const
    {
        return _instanceMap.count(name) != 0;
    }

    /**
     * Resolves an instance. An answer stores its values, and tells the
     * listeners if the instance is new or they changed. warn=false keeps a
     * retry's failure out of the log.
     */
    ResolveOutcome _resolve(const std::string& name,
                            const std::wstring& fullName,
                            const bool warn = true)
    {
        auto resolution = std::make_unique<detail::Resolution>();
        resolution->queryName = fullName;

        auto& request = resolution->request;
        request.Version = DNS_QUERY_REQUEST_VERSION1;
        request.InterfaceIndex = 0; // any
        request.QueryName = &resolution->queryName[0];
        request.pResolveCompletionCallback = &detail::Resolution::onComplete;
        request.pQueryContext = resolution.get();

        const DNS_STATUS status =
            DnsServiceResolve(&request, &resolution->cancel);
        if (status != DNS_REQUEST_PENDING)
        {
            SERVUS_WINDNS_WARN << "DnsServiceResolve error " << status << " "
                               << detail::errorString(status) << " for "
                               << name << std::endl;
            return ResolveOutcome::noAnswer;
        }

        if (!resolution->completion.wait(RESOLVE_TIMEOUT_MS))
        {
            DnsServiceResolveCancel(&resolution->cancel);
            if (!resolution->completion.wait(CANCEL_TIMEOUT_MS))
            {
                SERVUS_WINDNS_WARN << "Resolve cancel for " << name
                                   << " not confirmed; its request is left "
                                      "allocated"
                                   << std::endl;
                resolution.release();
                return ResolveOutcome::noAnswer;
            }
        }

        const DWORD result = resolution->completion.getStatus();
        if (result == ERROR_SUCCESS && resolution->found)
        {
            _store(name, std::move(resolution->values));
            return ResolveOutcome::answered;
        }

        if (result == ERROR_SUCCESS || result == ERROR_CANCELLED ||
            result == ERROR_TIMEOUT)
        {
            if (warn)
                SERVUS_WINDNS_WARN << "Resolving " << name
                                   << " got no answer within "
                                   << RESOLVE_TIMEOUT_MS << " ms" << std::endl;
            return ResolveOutcome::noAnswer;
        }

        if (warn)
            SERVUS_WINDNS_WARN << "Resolving " << name << " failed with error "
                               << result << " " << detail::errorString(result)
                               << std::endl;
        return ResolveOutcome::failed;
    }

    void _store(const std::string& name, ValueMap values)
    {
        // Replaced, not merged: the instance may now be a restarted service
        // whose record no longer has keys the old one had.
        const auto known = _instanceMap.find(name);
        if (known != _instanceMap.end() && known->second == values)
            return; // as it was: listeners already know it

        _instanceMap[name] = std::move(values);
        for (Listener* listener : _listeners)
            listener->instanceAdded(name);
    }

    /** Listeners only hear an instance removed that they heard added. */
    void _remove(const std::string& name)
    {
        if (_instanceMap.erase(name) == 0)
            return;

        for (Listener* listener : _listeners)
            listener->instanceRemoved(name);
    }
};
} // namespace windns
} // namespace servus

#endif
