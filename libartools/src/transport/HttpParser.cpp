// SPDX-License-Identifier: GPL-3.0-or-later
//
// Copyright (C) 2026 Daniel Grafe <dgrafe@dgrafe.de>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

#include "HttpParser.h"

#include <algorithm>
#include <cctype>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace artools {
namespace transport {
namespace detail {

constexpr char kHeaderSep[] = "\r\n\r\n";
constexpr char kCrlf[] = "\r\n";
constexpr std::size_t kHeaderSepLen = 4;
constexpr std::size_t kCrlfLen = 2;
constexpr std::size_t kMaxHeaderBytes = std::size_t{64} * 1024;
constexpr std::size_t kMaxChunkLineBytes = std::size_t{8} * 1024;
constexpr std::size_t kErrorBodyLimit = 512;

std::string trimOws(std::string_view value) {
  std::size_t first = 0;
  while (first < value.size() &&
         (value[first] == ' ' || value[first] == '\t'))
    ++first;
  std::size_t last = value.size();
  while (last > first &&
         (value[last - 1] == ' ' || value[last - 1] == '\t'))
    --last;
  return std::string(value.substr(first, last - first));
}

std::string toLowerAscii(std::string value) {
  for (char &c : value)
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return value;
}

std::size_t parseDecimalSize(std::string_view value) {
  if (value.empty())
    throw std::runtime_error("invalid Content-Length header");
  std::size_t result = 0;
  for (char c : value) {
    if (!std::isdigit(static_cast<unsigned char>(c)))
      throw std::runtime_error("invalid Content-Length header");
    const std::size_t digit = static_cast<std::size_t>(c - '0');
    if (result > (std::numeric_limits<std::size_t>::max() - digit) / 10)
      throw std::runtime_error("Content-Length header overflows");
    result = result * 10 + digit;
  }
  return result;
}

std::size_t parseChunkSizeLine(std::string_view line) {
  const std::size_t ext = line.find(';');
  const std::string_view sizeText =
      ext == std::string_view::npos ? line : line.substr(0, ext);
  if (sizeText.empty())
    throw std::runtime_error("invalid chunk size in HTTP response");

  std::size_t result = 0;
  for (char c : sizeText) {
    int digit = -1;
    if (c >= '0' && c <= '9')
      digit = c - '0';
    else if (c >= 'a' && c <= 'f')
      digit = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F')
      digit = c - 'A' + 10;
    if (digit < 0)
      throw std::runtime_error("invalid chunk size in HTTP response");
    const std::size_t d = static_cast<std::size_t>(digit);
    if (result > (std::numeric_limits<std::size_t>::max() - d) / 16)
      throw std::runtime_error("chunk size overflows");
    result = result * 16 + d;
  }
  return result;
}

std::string formatHttpError(const std::string &context, int status,
                            std::string_view detail) {
  std::string message = context + ": HTTP request failed (status " +
                        (status == 0 ? std::string("unparseable")
                                     : std::to_string(status)) +
                        ")";
  if (!detail.empty()) {
    message += ": ";
    const std::size_t shown = std::min(detail.size(), kErrorBodyLimit);
    message.append(detail.data(), shown);  // NOLINT(bugprone-suspicious-stringview-data-usage) - explicit length
    if (detail.size() > kErrorBodyLimit)
      message += "...";
  }
  return message;
}

ResponseHead parseResponseHead(const TLSClient::BinaryContainer_t &response,
                               std::size_t sepPos) {
  if (response.size() < sepPos + kHeaderSepLen)
    throw std::runtime_error("invalid HTTP response: incomplete headers");

  auto findCrlf = [&](std::size_t from, std::size_t limit) -> std::size_t {
    if (from >= limit)
      return std::string::npos;
    auto begin = response.begin() + static_cast<std::ptrdiff_t>(from);
    auto end = response.begin() + static_cast<std::ptrdiff_t>(limit);
    auto it = std::search(begin, end, std::begin(kCrlf), std::end(kCrlf) - 1);
    if (it == end)
      return std::string::npos;
    return static_cast<std::size_t>(it - response.begin());
  };

  std::size_t statusEnd = findCrlf(0, sepPos);
  if (statusEnd == std::string::npos)
    statusEnd = sepPos;

  const std::string_view statusLine(
      reinterpret_cast<const char *>(response.data()), statusEnd);
  if (statusLine.size() < 12 || statusLine.substr(0, 5) != "HTTP/")
    throw std::runtime_error("invalid HTTP response: malformed status line");
  const std::size_t sp = statusLine.find(' ');
  if (sp == std::string_view::npos || sp + 4 > statusLine.size())
    throw std::runtime_error("invalid HTTP response: malformed status line");
  for (std::size_t i = 1; i <= 3; ++i) {
    if (!std::isdigit(static_cast<unsigned char>(statusLine[sp + i])))
      throw std::runtime_error(
          "invalid HTTP response: malformed status line");
  }
  if (sp + 4 < statusLine.size() && statusLine[sp + 4] != ' ')
    throw std::runtime_error("invalid HTTP response: malformed status line");
  const int status = (statusLine[sp + 1] - '0') * 100 +
                     (statusLine[sp + 2] - '0') * 10 +
                     (statusLine[sp + 3] - '0');
  if (status < 100 || status > 599)
    throw std::runtime_error("invalid HTTP response: invalid status code");

  ResponseHead head;
  head.bodyStart = sepPos + kHeaderSepLen;
  head.status = status;
  bool hasContentLength = false;
  bool hasTransferEncoding = false;
  bool chunked = false;
  std::vector<std::string> transferTokens;

  std::size_t pos = statusEnd == sepPos ? sepPos : statusEnd + kCrlfLen;
  while (pos < sepPos) {
    std::size_t lineEnd = findCrlf(pos, sepPos);
    const bool lastLine = lineEnd == std::string::npos;
    if (lastLine)
      lineEnd = sepPos;
    if (lineEnd == pos)
      throw std::runtime_error("invalid HTTP response: malformed header");

    const std::string_view line(
        reinterpret_cast<const char *>(response.data() + pos),
        lineEnd - pos);
    if (line.front() == ' ' || line.front() == '\t')
      throw std::runtime_error(
          "invalid HTTP response: folded header not supported");

    const std::size_t colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0)
      throw std::runtime_error("invalid HTTP response: malformed header");
    const std::string name = toLowerAscii(std::string(line.substr(0, colon)));
    if (name.find(' ') != std::string::npos ||
        name.find('\t') != std::string::npos)
      throw std::runtime_error("invalid HTTP response: malformed header");
    const std::string value = trimOws(line.substr(colon + 1));
    head.headers.push_back({name, value});

    if (name == "content-length") {
      const std::size_t length = parseDecimalSize(value);
      if (hasContentLength && head.contentLength != length)
        throw std::runtime_error(
            "invalid HTTP response: conflicting Content-Length headers");
      hasContentLength = true;
      head.contentLength = length;
    } else if (name == "transfer-encoding") {
      hasTransferEncoding = true;
      std::size_t start = 0;
      for (;;) {
        const std::size_t comma = value.find(',', start);
        const std::string token = toLowerAscii(trimOws(
            std::string_view(value).substr(
                start, comma == std::string::npos ? std::string::npos
                                                  : comma - start)));
        if (token.empty())
          throw std::runtime_error(
              "invalid HTTP response: malformed Transfer-Encoding");
        transferTokens.push_back(token);
        if (comma == std::string::npos)
          break;
        start = comma + 1;
      }
    }
    pos = lastLine ? sepPos : lineEnd + kCrlfLen;
  }
  if (pos != sepPos)
    throw std::runtime_error("invalid HTTP response: malformed header block");

  if (hasTransferEncoding) {
    for (std::size_t i = 0; i < transferTokens.size(); ++i) {
      const std::string &token = transferTokens[i];
      if (token == "chunked") {
        if (chunked || i + 1 != transferTokens.size())
          throw std::runtime_error(
              "invalid HTTP response: malformed Transfer-Encoding");
        chunked = true;
      } else if (token != "identity") {
        throw std::runtime_error(
            "unsupported Transfer-Encoding in HTTP response: " + token);
      }
    }
    if (!chunked)
      throw std::runtime_error(
          "unsupported Transfer-Encoding in HTTP response");
  }
  if (hasContentLength && hasTransferEncoding)
    throw std::runtime_error(
        "invalid HTTP response: both Content-Length and Transfer-Encoding");

  if (chunked) {
    head.framing = Framing::Chunked;
  } else if (hasContentLength) {
    head.framing = Framing::ContentLength;
  } else {
    head.framing = Framing::CloseDelimited;
  }
  return head;
}

std::string decodeChunkedBody(const TLSClient::BinaryContainer_t &response,
                              const ChunkedDecodeRange &range) {
  std::string out;
  std::size_t pos = range.bodyStart;
  for (;;) {
    if (pos >= response.size())
      throw std::runtime_error("truncated chunked HTTP response");
    auto lineBegin = response.begin() + static_cast<std::ptrdiff_t>(pos);
    auto lineEndIt = std::search(lineBegin, response.end(), std::begin(kCrlf),
                                 std::end(kCrlf) - 1);
    if (lineEndIt == response.end())
      throw std::runtime_error("truncated chunked HTTP response");
    const std::size_t lineEnd =
        static_cast<std::size_t>(lineEndIt - response.begin());
    const std::size_t chunkSize = parseChunkSizeLine(std::string_view(
        reinterpret_cast<const char *>(response.data() + pos),
        lineEnd - pos));
    pos = lineEnd + kCrlfLen;
    if (chunkSize == 0) {
      for (;;) {
        if (pos >= response.size())
          throw std::runtime_error("truncated chunked HTTP response");
        auto trailerBegin =
            response.begin() + static_cast<std::ptrdiff_t>(pos);
        auto trailerEndIt = std::search(
            trailerBegin, response.end(), std::begin(kCrlf),
            std::end(kCrlf) - 1);
        if (trailerEndIt == response.end())
          throw std::runtime_error("truncated chunked HTTP response");
        const std::size_t trailerEnd =
            static_cast<std::size_t>(trailerEndIt - response.begin());
        if (trailerEnd == pos)
          return out;
        const std::string_view trailer(
            reinterpret_cast<const char *>(response.data() + pos),
            trailerEnd - pos);
        if (trailer.front() == ' ' || trailer.front() == '\t' ||
            trailer.find(':') == std::string_view::npos)
          throw std::runtime_error(
              "invalid trailer in chunked HTTP response");
        pos = trailerEnd + kCrlfLen;
      }
    }
    if (chunkSize > response.size() - pos)
      throw std::runtime_error("truncated chunked HTTP response");
    if (out.size() < range.maxOutput) {
      const std::size_t remainingOutput = range.maxOutput - out.size();
      const std::size_t copySize = std::min(chunkSize, remainingOutput);
      out.append(reinterpret_cast<const char *>(response.data() + pos),
                 copySize);
    }
    pos += chunkSize;
    if (response.size() - pos < kCrlfLen || response[pos] != '\r' ||
        response[pos + 1] != '\n')
      throw std::runtime_error(
          "invalid chunk delimiter in chunked HTTP response");
    pos += kCrlfLen;
  }
}

std::string extractPayloadPrefix(const TLSClient::BinaryContainer_t &response,
                                 std::size_t maxOutput) {
  auto sep = std::search(response.begin(), response.end(),
                         std::begin(kHeaderSep), std::end(kHeaderSep) - 1);
  if (sep == response.end())
    throw std::runtime_error(
        "invalid HTTP response: missing header separator");
  const std::size_t sepPos = static_cast<std::size_t>(sep - response.begin());
  const ResponseHead head = parseResponseHead(response, sepPos);

  if (head.framing == Framing::Chunked)
    return decodeChunkedBody(response, {head.bodyStart, maxOutput});
  if (head.framing == Framing::ContentLength) {
    if (response.size() - head.bodyStart < head.contentLength)
      throw std::runtime_error("invalid HTTP response: truncated body");
    return std::string(
        reinterpret_cast<const char *>(response.data() + head.bodyStart),
        std::min(head.contentLength, maxOutput));
  }
  return std::string(
      reinterpret_cast<const char *>(response.data() + head.bodyStart),
      std::min(response.size() - head.bodyStart, maxOutput));
}

StreamResponseReader::StreamResponseReader(std::size_t maxBytes,
                                           const char *context)
    : maxBytes_(maxBytes), context_(context) {}

void StreamResponseReader::throwTooLarge() const {
  throw std::runtime_error(std::string(context_) +
                           ": HTTP response exceeds limit of " +
                           std::to_string(maxBytes_) + " bytes");
}

void StreamResponseReader::throwHeadersTooLarge() const {
  throw std::runtime_error(std::string(context_) +
                           ": HTTP response headers exceed limit");
}

void StreamResponseReader::emit(const std::uint8_t *data, std::size_t size,
                                const TLSClient::BodySink &sink) {
  if (size == 0)
    return;
  if (size > maxBytes_ - bodyBytes_)
    throwTooLarge();
  sink(data, size);
  bodyBytes_ += size;
}

void StreamResponseReader::consumeChunked(
    const TLSClient::BodySink &sink) {
  for (;;) {
    if (phase_ == Phase::ChunkedSize) {
      const std::size_t pos = pending_.find("\r\n");
      if (pos == std::string::npos) {
        if (pending_.size() > kMaxChunkLineBytes)
          throw std::runtime_error(
              std::string(context_) + ": chunk size line exceeds limit");
        break;
      }
      if (pos > kMaxChunkLineBytes)
        throw std::runtime_error(
            std::string(context_) + ": chunk size line exceeds limit");
      chunkRemaining_ =
          parseChunkSizeLine(std::string_view(pending_.data(), pos));
      pending_.erase(0, pos + kCrlfLen);
      rawConsumed_ += pos + kCrlfLen;
      if (chunkRemaining_ > maxBytes_ - bodyBytes_)
        throwTooLarge();
      phase_ = chunkRemaining_ == 0 ? Phase::ChunkedTrailer
                                    : Phase::ChunkedData;
    } else if (phase_ == Phase::ChunkedData) {
      if (pending_.empty())
        break;
      const std::size_t take = std::min(chunkRemaining_, pending_.size());
      emit(reinterpret_cast<const std::uint8_t *>(pending_.data()), take, sink);
      pending_.erase(0, take);
      rawConsumed_ += take;
      chunkRemaining_ -= take;
      if (chunkRemaining_ != 0)
        break;
      if (pending_.size() < kCrlfLen)
        break;
      if (pending_[0] != '\r' || pending_[1] != '\n')
        throw std::runtime_error(
            std::string(context_) +
            ": invalid chunk delimiter in HTTP response");
      pending_.erase(0, kCrlfLen);
      rawConsumed_ += kCrlfLen;
      phase_ = Phase::ChunkedSize;
    } else if (phase_ == Phase::ChunkedTrailer) {
      const std::size_t trailerPos = pending_.find("\r\n");
      if (trailerPos == std::string::npos) {
        if (pending_.size() > kMaxChunkLineBytes)
          throw std::runtime_error(
              std::string(context_) + ": chunk trailer line exceeds limit");
        break;
      }
      if (trailerPos > kMaxChunkLineBytes)
        throw std::runtime_error(
            std::string(context_) + ": chunk trailer line exceeds limit");
      if (trailerPos == 0) {
        pending_.erase(0, kCrlfLen);
        rawConsumed_ += kCrlfLen;
        phase_ = Phase::Complete;
        break;
      }
      const std::string_view trailer(pending_.data(), trailerPos);
      if (trailer.front() == ' ' || trailer.front() == '\t' ||
          trailer.find(':') == std::string_view::npos)
        throw std::runtime_error(
            std::string(context_) +
            ": invalid trailer in chunked HTTP response");
      pending_.erase(0, trailerPos + kCrlfLen);
      rawConsumed_ += trailerPos + kCrlfLen;
    } else {
      break;
    }
  }
}

void StreamResponseReader::processBody(const std::uint8_t *data,
                                       std::size_t size,
                                       const TLSClient::BodySink &sink) {
  if (phase_ == Phase::ContentLength) {
    const std::size_t take = std::min(contentRemaining_, size);
    emit(data, take, sink);
    rawConsumed_ += take;
    contentRemaining_ -= take;
    if (contentRemaining_ == 0)
      phase_ = Phase::Complete;
  } else if (phase_ == Phase::ChunkedSize ||
             phase_ == Phase::ChunkedData ||
             phase_ == Phase::ChunkedTrailer) {
    pending_.append(reinterpret_cast<const char *>(data), size);
    consumeChunked(sink);
  } else if (phase_ == Phase::CloseDelimited) {
    emit(data, size, sink);
    rawConsumed_ += size;
  }
}

bool StreamResponseReader::feed(const std::uint8_t *data, std::size_t size,
                                const TLSClient::BodySink &sink) {
  if (phase_ == Phase::Complete)
    return true;

  if (phase_ == Phase::Headers) {
    if (size == 0)
      return false;
    headerBuf_.insert(headerBuf_.end(), data, data + size);
    auto searchBegin =
        headerBuf_.begin() + static_cast<std::ptrdiff_t>(headerSearchFrom_);
    auto sep = std::search(searchBegin, headerBuf_.end(),
                           std::begin(kHeaderSep), std::end(kHeaderSep) - 1);
    if (sep == headerBuf_.end()) {
      if (headerBuf_.size() > kMaxHeaderBytes)
        throwHeadersTooLarge();
      headerSearchFrom_ = headerBuf_.size() >= kHeaderSepLen - 1
                              ? headerBuf_.size() - (kHeaderSepLen - 1)
                              : 0;
      return false;
    }
    const std::size_t sepPos =
        static_cast<std::size_t>(sep - headerBuf_.begin());
    head_ = parseResponseHead(headerBuf_, sepPos);
    headersParsed_ = true;
    rawConsumed_ += head_.bodyStart;
    const std::size_t leftover = headerBuf_.size() - head_.bodyStart;

    if (head_.framing == Framing::ContentLength) {
      phase_ = Phase::ContentLength;
      contentRemaining_ = head_.contentLength;
      if (contentRemaining_ > maxBytes_)
        throwTooLarge();
      if (leftover > 0) {
        const std::size_t take = std::min(contentRemaining_, leftover);
        emit(headerBuf_.data() + head_.bodyStart, take, sink);
        rawConsumed_ += take;
        contentRemaining_ -= take;
      }
      if (contentRemaining_ == 0)
        phase_ = Phase::Complete;
    } else if (head_.framing == Framing::Chunked) {
      phase_ = Phase::ChunkedSize;
      pending_.assign(
          reinterpret_cast<const char *>(headerBuf_.data() + head_.bodyStart),
          leftover);
      consumeChunked(sink);
    } else {
      phase_ = Phase::CloseDelimited;
      if (leftover > 0) {
        emit(headerBuf_.data() + head_.bodyStart, leftover, sink);
        rawConsumed_ += leftover;
      }
    }
    headerBuf_.clear();
    headerBuf_.shrink_to_fit();
    return phase_ == Phase::Complete;
  }

  processBody(data, size, sink);
  return phase_ == Phase::Complete;
}

bool StreamResponseReader::finish(const TLSClient::BodySink &) {
  if (phase_ == Phase::Complete)
    return true;
  if (phase_ == Phase::CloseDelimited && headersParsed_) {
    phase_ = Phase::Complete;
    return true;
  }
  throw std::runtime_error(
      std::string(context_) +
      ": connection closed before complete HTTP response");
}

} // namespace detail

std::string TLSClient::HttpResponse::header(const std::string &name) const {
  const std::string key = detail::toLowerAscii(name);
  for (const auto &h : headers) {
    if (h.name == key)
      return h.value;
  }
  return {};
}

int TLSClient::getHttpStatusCode(const BinaryContainer_t &response) {
  auto lineEndIt =
      std::search(response.begin(), response.end(), std::begin(detail::kCrlf),
                  std::end(detail::kCrlf) - 1);
  if (lineEndIt == response.end())
    return 0;
  const std::size_t lineEnd =
      static_cast<std::size_t>(lineEndIt - response.begin());
  const std::string_view statusLine(
      reinterpret_cast<const char *>(response.data()), lineEnd);
  if (statusLine.size() < 12 || statusLine.substr(0, 5) != "HTTP/")
    return 0;
  const std::size_t sp = statusLine.find(' ');
  if (sp == std::string_view::npos || sp + 4 > statusLine.size())
    return 0;
  for (std::size_t i = 1; i <= 3; ++i) {
    if (!std::isdigit(static_cast<unsigned char>(statusLine[sp + i])))
      return 0;
  }
  if (sp + 4 < statusLine.size() && statusLine[sp + 4] != ' ')
    return 0;
  const int status = (statusLine[sp + 1] - '0') * 100 +
                     (statusLine[sp + 2] - '0') * 10 +
                     (statusLine[sp + 3] - '0');
  if (status < 100 || status > 599)
    return 0;
  return status;
}

std::string TLSClient::extractPayload(const BinaryContainer_t &response) {
  auto sep = std::search(response.begin(), response.end(),
                         std::begin(detail::kHeaderSep), std::end(detail::kHeaderSep) - 1);
  if (sep == response.end())
    throw std::runtime_error(
        "invalid HTTP response: missing header separator");
  const std::size_t sepPos = static_cast<std::size_t>(sep - response.begin());
  const detail::ResponseHead head = detail::parseResponseHead(response, sepPos);

  if (head.framing == detail::Framing::Chunked)
    return detail::decodeChunkedBody(
        response,
        {head.bodyStart, std::numeric_limits<std::size_t>::max()});
  if (head.framing == detail::Framing::ContentLength) {
    if (response.size() - head.bodyStart < head.contentLength)
      throw std::runtime_error("invalid HTTP response: truncated body");
    return std::string(
        reinterpret_cast<const char *>(response.data() + head.bodyStart),
        head.contentLength);
  }
  return std::string(
      reinterpret_cast<const char *>(response.data() + head.bodyStart),
      response.size() - head.bodyStart);
}

void TLSClient::ensureHttpSuccess(const BinaryContainer_t &response,
                                  const std::string &context) {
  const int status = getHttpStatusCode(response);
  if (status < 200 || status > 299) {
    std::string bodyDetail;
    try {
      bodyDetail = detail::extractPayloadPrefix(
          response, detail::kErrorBodyLimit + 1);
    } catch (const std::exception &) { // NOLINT(bugprone-empty-catch) - optional error detail
    }
    throw std::runtime_error(
        detail::formatHttpError(context, status, bodyDetail));
  }
}

void TLSClient::ensureHttpSuccess(const HttpResponse &response,
                                  const std::string &context) {
  if (response.ok())
    return;
  throw std::runtime_error(
      detail::formatHttpError(context, response.status, response.body));
}
} // namespace transport
} // namespace artools
