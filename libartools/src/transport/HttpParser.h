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

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "transport/TLSClient.h"

namespace artools {
namespace transport {
namespace detail {

/**
 * @brief HTTP response body framing mode.
 */
enum class Framing { CloseDelimited, ContentLength, Chunked };

/**
 * @brief Parsed response status line, headers and framing metadata.
 */
struct ResponseHead {
  std::size_t bodyStart = 0;
  Framing framing = Framing::CloseDelimited;
  std::size_t contentLength = 0;
  int status = 0;
  std::vector<TLSClient::HttpHeader> headers;
};

/**
 * @brief Parses and validates an HTTP response head from raw bytes.
 *
 * @param response raw response bytes containing headers and body
 * @param sepPos   position of the first "

" header separator
 * @return         parsed status, headers and framing information
 * @throws std::runtime_error if the status line, headers or framing are
 *         malformed or inconsistent
 */
ResponseHead parseResponseHead(const TLSClient::BinaryContainer_t &response,
                               std::size_t sepPos);

/**
 * @brief Byte range for decoding a chunked response body.
 */
struct ChunkedDecodeRange {
  std::size_t bodyStart = 0;
  std::size_t maxOutput = 0;
};

/**
 * @brief Decodes a complete chunked HTTP response body.
 *
 * @param response raw response bytes containing headers and body
 * @param range    body start offset and maximum decoded output length
 * @return         the concatenated, decoded body (capped at maxOutput)
 * @throws std::runtime_error if chunk sizes, delimiters, trailers or
 *         truncation are invalid
 */
std::string decodeChunkedBody(const TLSClient::BinaryContainer_t &response,
                              const ChunkedDecodeRange &range);

/**
 * @brief Incrementally parses one HTTP response and emits decoded body bytes.
 *
 * The reader validates headers and framing, enforces header and body limits
 * and decodes Content-Length, chunked and close-delimited responses. It also
 * tracks how many raw bytes were consumed so the legacy raw read path can
 * reuse the same parser.
 */
class StreamResponseReader {
public:
  /**
   * @brief Creates a reader for one HTTP response.
   *
   * @param maxBytes maximum decoded body size in bytes
   * @param context  operation name used as error message prefix
   */
  StreamResponseReader(std::size_t maxBytes, const char *context);

  /**
   * @brief Feeds raw response bytes and emits any decoded body chunks.
   *
   * @param data raw bytes received from the connection
   * @param size number of bytes in data
   * @param sink callback receiving decoded body chunks
   * @return     true once the response is complete
   * @throws std::runtime_error if parsing or size limits fail
   */
  bool feed(const std::uint8_t *data, std::size_t size,
            const TLSClient::BodySink &sink);

  /**
   * @brief Signals end-of-stream from the connection.
   *
   * Close-delimited responses become complete at EOF; all other framing
   * modes require that completion was already detected by feed().
   *
   * @param sink callback receiving decoded body chunks
   * @return     true when the response is complete
   * @throws std::runtime_error if the response ended before completion
   */
  bool finish(const TLSClient::BodySink &sink);

  /**
   * @brief Returns the parsed response head.
   * @return the parsed status, headers and framing metadata
   */
  const ResponseHead &head() const { return head_; }

  /**
   * @brief Reports whether the response headers have been parsed.
   * @return true after the header separator was found and validated
   */
  bool headersParsed() const { return headersParsed_; }

  /**
   * @brief Returns the number of decoded body bytes emitted so far.
   * @return decoded body size in bytes
   */
  std::size_t bodyBytes() const { return bodyBytes_; }

  /**
   * @brief Returns the number of raw response bytes consumed so far.
   * @return raw bytes consumed, including headers and chunk framing
   */
  std::size_t rawBytesConsumed() const { return rawConsumed_; }

private:
  enum class Phase {
    Headers,
    ContentLength,
    ChunkedSize,
    ChunkedData,
    ChunkedTrailer,
    CloseDelimited,
    Complete
  };

  /**
   * @brief Processes body bytes according to the detected framing.
   * @param data raw body bytes
   * @param size number of bytes in data
   * @param sink callback receiving decoded body chunks
   */
  void processBody(const std::uint8_t *data, std::size_t size,
                   const TLSClient::BodySink &sink);

  /**
   * @brief Decodes buffered chunked body data.
   * @param sink callback receiving decoded body chunks
   */
  void consumeChunked(const TLSClient::BodySink &sink);

  /**
   * @brief Validates the size limit and forwards decoded bytes to the sink.
   * @param data decoded body bytes
   * @param size number of bytes in data
   * @param sink callback receiving decoded body chunks
   * @throws std::runtime_error if the body size limit is exceeded
   */
  void emit(const std::uint8_t *data, std::size_t size,
            const TLSClient::BodySink &sink);

  /**
   * @brief Throws the body size limit error for this reader.
   */
  [[noreturn]] void throwTooLarge() const;

  /**
   * @brief Throws the header size limit error for this reader.
   */
  [[noreturn]] void throwHeadersTooLarge() const;

  std::size_t maxBytes_;
  const char *context_;
  Phase phase_ = Phase::Headers;
  ResponseHead head_;
  bool headersParsed_ = false;
  std::size_t headerSearchFrom_ = 0;
  std::vector<std::uint8_t> headerBuf_;
  std::string pending_;
  std::size_t contentRemaining_ = 0;
  std::size_t chunkRemaining_ = 0;
  std::size_t bodyBytes_ = 0;
  std::size_t rawConsumed_ = 0;
};

} // namespace detail
} // namespace transport
} // namespace artools
